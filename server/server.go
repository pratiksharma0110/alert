package server

import (
	"alert/handlers"
	"alert/middlewares"

	"net/http"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

func SetupRouter(pool *pgxpool.Pool) *gin.Engine {
	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:3000"},
		AllowMethods:     []string{"GET", "POST", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type"},
		AllowCredentials: true,
	}))

	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "Welcome to failed login tracker"})
	})

	r.GET("/hello-world", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "Hello, world!"})
	})

	r.POST("/auth/register", handlers.SignUp(pool))
	r.POST("/auth/login", handlers.Login(pool))

	auth := r.Group("/")
	auth.Use(middlewares.AuthMiddleware())

	auth.GET("/auth/check", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "authenticated"})
	})

	auth.GET("/login-events", middlewares.RoleMiddleware("analyst", "manager"), handlers.GetRecentLoginEvents(pool))

	auth.GET("/alerts", middlewares.RoleMiddleware("manager"), handlers.GetSusEvents(pool))

	auth.GET("/export-csv", middlewares.RoleMiddleware("manager"), handlers.ExportCSV(pool))

	return r

}
