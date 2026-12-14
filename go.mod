module github.com/di0rio/sentinel-forge

go 1.27.0

// CI installs this via setup-go; 1.27.5 fixes GO-2026-7038 in encoding/json, which replay.go reaches.
toolchain go1.27.5

require (
	github.com/goccy/go-yaml v1.19.2
	github.com/spf13/cobra v1.10.2
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
)
