module github.com/loudmumble/lamprey

go 1.24.2

require (
	github.com/google/gopacket v1.1.19
	github.com/gorilla/websocket v1.5.3
	github.com/spf13/cobra v1.10.2
	golang.org/x/net v0.23.0
	gopkg.in/yaml.v3 v3.0.1
)

require github.com/cilium/ebpf v0.17.0 // indirect

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/loudmumble/syscalld v0.0.0
	github.com/spf13/pflag v1.0.9 // indirect
	golang.org/x/sys v0.38.0 // indirect
)

replace github.com/loudmumble/syscalld => ../syscalld
