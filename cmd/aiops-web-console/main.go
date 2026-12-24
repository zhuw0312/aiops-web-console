package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"aiops-web-console/internal/app"
)

func main() {
	configPath := flag.String("config", "", "optional JSON config file")
	flag.Parse()

	cfg, err := app.LoadConfigFile(*configPath)
	if err != nil {
		log.Fatal(err)
	}

	server, err := app.NewServer(cfg)
	if err != nil {
		log.Fatal(err)
	}

	httpServer := &http.Server{
		Addr:              cfg.WebAddr,
		Handler:           server.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	log.Printf("aiops web console listening on http://%s", cfg.WebAddr)
	if err := httpServer.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
