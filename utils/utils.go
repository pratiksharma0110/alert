package utils

import (
	"alert/queries"
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func LoginInfoLogger(ctx context.Context, pool *pgxpool.Pool, username string, userID string, ipaddr string, country string, status string) (int64, error) {

	loc, err := time.LoadLocation("Asia/Kathmandu")
	if err != nil {
		return 0, err
	}

	now := time.Now().In(loc)

	logFormat := fmt.Sprintf("[%v] %s user_id=%v ip=%v", now, status, username, ipaddr)
	fmt.Println(logFormat)

	err = os.MkdirAll("log", os.ModePerm)
	if err != nil {
		fmt.Println("Error creating log directory:", err)
	}
	//log file is created daily
	logFile := fmt.Sprintf("log/%s.txt", now.Format("2006-01-02"))
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err == nil {
		defer f.Close()
		fmt.Fprintln(f, logFormat)
	} else {
		fmt.Println("Error opening log file:", err)
	}

	var dbStatus string
	if status == "LOGIN_SUCCESS" {
		dbStatus = "SUCCESS"
	} else {
		dbStatus = "FAIL"
	}

	var loginEventID int64

	err = pool.QueryRow(ctx, queries.Query.LoginLog, userID, ipaddr, country, dbStatus).Scan(&loginEventID)

	return loginEventID, err
}

type User struct {
	ID             string
	Role           string
	HashedPassword []byte
}

func GetUserByUsername(ctx context.Context, pool *pgxpool.Pool, username string) (*User, error) {
	var user User
	err := pool.QueryRow(ctx, queries.Query.RetrieveUser, username).Scan(&user.ID, &user.Role, &user.HashedPassword)
	if err != nil {
		return nil, err
	}
	return &user, nil
}
func IsUserSuspicious(ctx context.Context, pool *pgxpool.Pool, userID string) bool {
	var count int
	_ = pool.QueryRow(ctx, queries.Query.IsSuspicious, userID).Scan(&count)
	return count > 0
}

func CheckPassword(hashed []byte, plain string) bool {
	return bcrypt.CompareHashAndPassword(hashed, []byte(plain)) == nil
}

func HandleFailedLogin(ctx context.Context, pool *pgxpool.Pool, userID, username, ip string, country string, c *gin.Context) {
	loginEventID, _ := LoginInfoLogger(ctx, pool, username, userID, ip, country, "LOGIN_FAIL")

	var failCount int
	_ = pool.QueryRow(ctx, queries.Query.DetectSus1, userID).Scan(&failCount)

	if failCount > 3 {
		_, _ = pool.Exec(ctx, queries.Query.SuspiciousLog, "MULTIPLE LOGIN FAILURE", loginEventID)
		c.JSON(http.StatusForbidden, gin.H{"message": "Please contact admin to recover your account."})
		return
	}

	c.JSON(http.StatusUnauthorized, gin.H{"message": "Invalid credentials"})
}

func HandleSuccessfulLogin(ctx context.Context, pool *pgxpool.Pool, userID, username, ip string, country string, c *gin.Context) {
	loginEventID, _ := LoginInfoLogger(ctx, pool, username, userID, ip, country, "LOGIN_SUCCESS")

	var countryCount int
	_ = pool.QueryRow(ctx, queries.Query.DetectSus2, userID).Scan(&countryCount)

	if countryCount >= 2 {
		_, _ = pool.Exec(ctx, queries.Query.SuspiciousLog, "DIFF COUNTRY LOGGED IN IN SHORT INTERVAL", loginEventID)
		c.JSON(http.StatusForbidden, gin.H{"message": "Please contact admin to recover your account."})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Login successful"})
}

func HandleUserRetrievalError(c *gin.Context, err error) {
	if err == pgx.ErrNoRows {
		c.JSON(http.StatusBadRequest, gin.H{"message": "User not registered, register now"})
	} else {
		c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
	}
}
