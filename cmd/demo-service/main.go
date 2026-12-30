package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"mirage/internal/demo"
	"mirage/internal/secret"
)

func main() {
	token := os.Getenv("LANTERN_GATEWAY_TOKEN")
	if token == "" {
		token = os.Getenv("MIRAGE_GATEWAY_TOKEN")
	}
	if err := secret.Require("LANTERN_GATEWAY_TOKEN", token); err != nil {
		log.Fatal(err)
	}
	s := &http.Server{Addr: ":8080", Handler: demo.NewJourney(token).Handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Fatal(s.ListenAndServe())
}
