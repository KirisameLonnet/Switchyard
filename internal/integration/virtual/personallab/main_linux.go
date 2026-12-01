// Command personallab supplies transport and a source-verifying HTTP target for
// the isolated GNS3 lab. It is infrastructure, not a Switchyard dataplane.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: personallab tun|site")
	}
	switch os.Args[1] {
	case "tun":
		f := flag.NewFlagSet("tun", flag.ExitOnError)
		name := f.String("name", "tun0", "isolated TUN interface")
		listen := f.String("listen", "", "local isolated UDP address")
		peer := f.String("peer", "", "fixed isolated UDP peer")
		_ = f.Parse(os.Args[2:])
		if err := tunnel(*name, *listen, *peer); err != nil {
			log.Fatal(err)
		}
	case "site":
		serve()
	case "namespace":
		info, err := os.Stat("/proc/self/ns/net")
		if err != nil {
			log.Fatal(err)
		}
		native, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			log.Fatal("network namespace stat unavailable")
		}
		if err := json.NewEncoder(os.Stdout).Encode(map[string]uint64{"device": uint64(native.Dev), "inode": native.Ino}); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("unknown lab utility")
	}
}

func tunnel(name, listen, peer string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("invalid TUN name")
	}
	device, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer device.Close()
	var request [40]byte
	copy(request[:16], name)
	*(*uint16)(unsafe.Pointer(&request[16])) = 0x1001 // IFF_TUN | IFF_NO_PI
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, device.Fd(), 0x400454ca, uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		return errno
	}
	local, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		return err
	}
	remote, err := net.ResolveUDPAddr("udp4", peer)
	if err != nil {
		return err
	}
	if remote.IP == nil || remote.IP.IsUnspecified() || remote.Port == 0 {
		return fmt.Errorf("fixed peer is required")
	}
	connection, err := net.ListenUDP("udp4", local)
	if err != nil {
		return err
	}
	defer connection.Close()
	errors := make(chan error, 2)
	go func() {
		packet := make([]byte, 65535)
		for {
			n, err := device.Read(packet)
			if err != nil {
				errors <- err
				return
			}
			if _, err = connection.WriteToUDP(packet[:n], remote); err != nil {
				errors <- err
				return
			}
		}
	}()
	go func() {
		packet := make([]byte, 65535)
		for {
			n, source, err := connection.ReadFromUDP(packet)
			if err != nil {
				errors <- err
				return
			}
			if source.Port != remote.Port || !source.IP.Equal(remote.IP) {
				continue
			}
			if n == 0 || packet[0]>>4 != 4 && packet[0]>>4 != 6 {
				continue
			}
			if _, err := device.Write(packet[:n]); err != nil {
				errors <- err
				return
			}
		}
	}()
	log.Printf("isolated lab transport ready on %s", name)
	return <-errors
}

func serve() {
	var alerts atomic.Uint64
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		source, _, _ := net.SplitHostPort(r.RemoteAddr)
		local, _, _ := net.SplitHostPort(r.Context().Value(http.LocalAddrContextKey).(net.Addr).String())
		service := "domestic"
		if local == "203.0.113.20" {
			service = "foreign"
		}
		if local == "203.0.113.90" || strings.HasPrefix(r.URL.Path, "/residential") {
			service = "residential-only"
		}
		allowed := service != "residential-only" || source == "198.18.1.30"
		status := http.StatusOK
		if !allowed {
			status = http.StatusForbidden
			alerts.Add(1)
		}
		record := map[string]any{"at": time.Now().UTC().Format(time.RFC3339Nano), "service": service, "source": source, "allowed": allowed, "alerts": alerts.Load(), "request": r.URL.Path}
		if !allowed {
			record["alarm"] = "访问错误：来源不是家宽出口"
		}
		encoded, _ := json.Marshal(record)
		log.Print(string(encoded))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(append(encoded, '\n'))
	})
	log.Fatal((&http.Server{Addr: ":80", ReadHeaderTimeout: 5 * time.Second}).ListenAndServe())
}
