package main

import (
	"log"
	"os"

	"github.com/juarseve/pwned-manager-backend/internal/api"
	"github.com/juarseve/pwned-manager-backend/internal/db"

	"github.com/joho/godotenv"
)

func main() {

	if err := godotenv.Load(); err != nil {
		log.Println(".env not found, using system variables")
	}

	db.InitDB()
	defer db.Close()

	router := api.SetupRouter()

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Println("Server running on port 8080")

	if err := router.Run("0.0.0.0:" + port); err != nil {
		log.Fatal("Could not start the server:", err)
	}
}
