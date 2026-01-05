package db

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	pool *pgxpool.Pool
	once sync.Once
)

func InitDB() {
	once.Do(func() {

		var err error

		pool, err = pgxpool.New(context.Background(), os.Getenv("DATABASE_URL"))

		if err != nil {
			log.Fatalf("Could not connect to Postgres: %v\n", err)
		}

		if err = pool.Ping(context.Background()); err != nil {
			log.Fatalf("Database not responding: %v\n", err)
		}

		fmt.Println("Postgres connection with pgxpool was successful")
	})
}

func GetPool() *pgxpool.Pool {

	if pool == nil {
		log.Fatal("Database has not been initialized")
	}

	return pool
}

func Close() {

	if pool != nil {
		pool.Close()
	}

}
