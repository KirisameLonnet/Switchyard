// This executable models only the procd/process/version contract. It does not
// implement DNS or stand in for a mosdns plugin compatibility test.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if filepath.Base(os.Args[0]) == "ubus" {
		raw, err := os.ReadFile("/etc/mosdns/service.json")
		if err != nil {
			os.Exit(1)
		}
		os.Stdout.Write(raw)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		// /proc/PID/exe argv[0] differs; executable identity remains the same.
		path, _ := os.Executable()
		if filepath.Base(path) == "mosdns" {
			fmt.Println("v5.3.3")
		} else {
			fmt.Println("v5.3.4")
		}
		return
	}
	for {
		time.Sleep(time.Hour)
	}
}
