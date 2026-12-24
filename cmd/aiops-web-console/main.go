package main

import (
	"flag"
	"log"
	"net/http"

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

	log.Printf("aiops web console listening on http://%s", cfg.WebAddr)
	if err := http.ListenAndServe(cfg.WebAddr, server.Routes()); err != nil {
		log.Fatal(err)
	}
}
