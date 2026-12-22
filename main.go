package main

import (
	"fmt"
	"go-certdist/command/client"
	"go-certdist/command/server"
	"go-certdist/common"
	"os"

	"github.com/rs/zerolog/log"
)

func main() {
	common.InitLogger()

	if len(os.Args) < 2 {
		printHelp()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "server":
		config := common.LoadServerConfig(configPathArg())
		server.StartServer(config)
	case "client":
		config := common.LoadClientConfig(configPathArg())
		client.ExecuteClient(config)
	case "keygen":
		if err := common.GenerateAndPrintKeyPair(); err != nil {
			log.Fatal().Err(err).Msg("Failed to generate key pair")
		}
	case "config":
		if len(os.Args) < 3 {
			log.Fatal().Msg("Usage: go-certdist config <server|client>")
		}
		switch os.Args[2] {
		case "server":
			common.WriteDummyServerConfig()
		case "client":
			common.WriteDummyClientConfig()
		default:
			log.Fatal().Str("command", os.Args[2]).Msg("Unknown config command")
		}
	case "help":
		printHelp()
	default:
		printHelp()
		log.Fatal().Str("command", os.Args[1]).Msg("Unknown command")
	}
}

// configPathArg returns the optional config file path argument, or "" to fall back to
// the CERTDIST_CONFIG_YAML64 environment variable.
func configPathArg() string {
	if len(os.Args) < 3 {
		return ""
	}
	return os.Args[2]
}

func printHelp() {
	fmt.Println(`go-certdist - A tool for distributing certificates.

Usage:

	go-certdist <command> [arguments]

The commands are:

	server [path]      start the server
	client [path]      start the client
	keygen             generate a new age key pair
	config <type>      write a dummy config file (server or client)
	help               print this help message

Instead of a config file path, the config can be supplied as a base64 encoded
YAML document in the CERTDIST_CONFIG_YAML64 environment variable.
	`)
}
