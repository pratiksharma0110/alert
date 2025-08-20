package handlers

import (
	"alert/queries"
	"alert/utils"
	"context"
	"net"
	"strconv"

	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// same payload for signup and sigin
type Request struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func isPayloadEmpty(req Request) bool {
	return strings.TrimSpace(req.Username) == "" || strings.TrimSpace(req.Password) == ""
}

func SignUp(pool *pgxpool.Pool) gin.HandlerFunc {

	return func(c *gin.Context) {

		var request Request

		if err := c.ShouldBindJSON(&request); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"message": "Invalid JSON payload"})
			return
		}

		if isPayloadEmpty(request) {
			c.JSON(http.StatusBadRequest, gin.H{
				"message": "provide all details",
			})
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		hashedPassword, err := bcrypt.GenerateFromPassword([]byte(request.Password), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": "Failed to hash password"})
			return
		}

		_, err = pool.Exec(ctx, queries.Query.Register, request.Username, string(hashedPassword))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": "Failed to register user"})
			return
		}

		c.JSON(http.StatusCreated, gin.H{"message": "User " + request.Username + " registered successfully"})
	}

}

func Login(pool *pgxpool.Pool) gin.HandlerFunc {

	return func(c *gin.Context) {
		var req Request
		if err := c.ShouldBindJSON(&req); err != nil || isPayloadEmpty(req) {
			c.JSON(http.StatusBadRequest, gin.H{"message": "Provide valid login details"})
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		ip := c.GetHeader("X-Test-IP") //fake ip to send during api call to simulate multi location login
		if ip == "" {
			ip = "192.168.1.10"
		}

		country := utils.LookupCountry(ip)
		if country == "Unknown" {
			country = "Nepal"
		}

		user, err := utils.GetUserByUsername(ctx, pool, req.Username)
		if err != nil {
			utils.HandleUserRetrievalError(c, err)
			return
		}
		//block user login if they are once flagged sus by server, only admin can remove it;
		if utils.IsUserSuspicious(ctx, pool, user.ID) {
			c.JSON(http.StatusForbidden, gin.H{"message": "Your account is suspended. Please contact admin."})
			return
		}
		//hanlde login
		if !utils.CheckPassword(user.HashedPassword, req.Password) {
			utils.HandleFailedLogin(ctx, pool, user.ID, req.Username, ip, country, c)
			return
		}
		token, err := utils.GenerateJWT(user.ID, req.Username, user.Role)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": "Could not generate token"})
			return
		}

		c.SetCookie(
			"token",
			token,
			300,
			"/",
			"",
			true,
			true,
		)
		utils.HandleSuccessfulLogin(ctx, pool, user.ID, req.Username, ip, country, c)
	}
}

type LoginEvent struct {
	Timestamp time.Time `json:"timestamp"`
	UserID    *string   `json:"user_id,omitempty"`
	Username  *string   `json:"username,omitempty"`
	IP        net.IP    `json:"ip"`
	Country   *string   `json:"country,omitempty"`
	Status    string    `json:"status"`
}

type SusEvent struct {
	Timestamp    time.Time `json:"timestamp"`
	UserID       *string   `json:"user_id,omitempty"`
	Username     *string   `json:"username,omitempty"`
	IP           net.IP    `json:"ip"`
	Country      *string   `json:"country,omitempty"`
	Status       string    `json:"status"`
	RuleType     string    `json:"rule_type,omitempty"`
	LoginEventID *int64    `json:"login_event_id,omitempty"`
}

func GetRecentLoginEvents(pool *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {
		limitStr := c.DefaultQuery("limit", "50")
		limit, err := strconv.Atoi(limitStr)
		if err != nil || limit <= 0 {
			limit = 50
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rows, err := pool.Query(ctx, queries.Query.GetLoginInfo, limit)

		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			return
		}
		defer rows.Close()

		events := []LoginEvent{}
		for rows.Next() {
			var e LoginEvent
			err := rows.Scan(&e.Timestamp, &e.UserID, &e.Username, &e.IP, &e.Country, &e.Status)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			events = append(events, e)
		}

		c.JSON(http.StatusOK, gin.H{
			"events": events,
		})
	}
}

func GetSusEvents(pool *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {
		limitStr := c.DefaultQuery("limit", "50")
		limit, err := strconv.Atoi(limitStr)
		if err != nil || limit <= 0 {
			limit = 50
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rows, err := pool.Query(ctx, queries.Query.GetSusInfo, limit)

		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			return
		}
		defer rows.Close()

		events := []SusEvent{}
		for rows.Next() {
			var e SusEvent
			err := rows.Scan(&e.Timestamp, &e.UserID, &e.Username, &e.IP, &e.Country, &e.Status, &e.RuleType, &e.LoginEventID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			events = append(events, e)
		}

		c.JSON(http.StatusOK, gin.H{
			"events": events,
		})
	}
}

func ExportCSV(pool *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {

		ctx := context.Background()
		conn, err := pool.Acquire(ctx)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": "Failed to acquire database connection"})
			return
		}
		defer conn.Release()

		c.Header("Content-Type", "text/csv")
		c.Header("Content-Disposition", "attachment; filename=table.csv")

		_, err = conn.Conn().PgConn().CopyTo(ctx, c.Writer, queries.Query.ExportCSV)

		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"message": "Error exporting CSV",
			})
		}

	}
}
