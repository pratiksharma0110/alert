package main

import (
	"alert/db"

	"alert/server"

	"log"

	"github.com/gin-contrib/cors"
	"github.com/joho/godotenv"
)

func init() {
	err := godotenv.Load()
	if err != nil {
		log.Println("No .env file found, relying on system environment variables")
	}

}

func main() {

	db := db.ConnectDB()
	defer db.Close()
	router := server.SetupRouter(db)

	router.Use(cors.Default()) //development mode only

	if err := router.Run(":8080"); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}

}
