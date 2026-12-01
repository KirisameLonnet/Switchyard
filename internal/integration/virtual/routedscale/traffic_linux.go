//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	payloadSize = 65536
	port        = "4480"
)

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "serve":
		return serve()
	case len(args) == 1 && args[0] == "verify":
		return verifyPolicy()
	case len(args) == 3 && args[0] == "measure":
		warmup, err := time.ParseDuration(args[1])
		if err != nil || warmup < time.Second || warmup > 30*time.Second {
			return errors.New("invalid trial warmup")
		}
		duration, err := time.ParseDuration(args[2])
		if err != nil || duration < time.Second || duration > time.Minute {
			return errors.New("invalid trial duration")
		}
		return measure(warmup, duration)
	case len(args) == 4 && args[0] == "install":
		if !slices.Contains([]string{"compile", "baseline", "product"}, args[3]) {
			return errors.New("unknown install mode")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		return install(ctx, args[1], args[2], args[3])
	default:
		return errors.New("usage: routedscale serve|verify | measure WARMUP DURATION | install DIRECTORY NODE compile|baseline|product")
	}
}

func serve() error {
	for _, family := range network {
		listener, err := net.Listen(family.name, ":"+port)
		if err != nil {
			return err
		}
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				go receiveBytes(connection)
			}
		}()
		udp, err := net.ListenPacket("udp"+family.name[3:], net.JoinHostPort(family.destination, port))
		if err != nil {
			return err
		}
		go func() {
			buf := make([]byte, 64)
			for {
				n, addr, err := udp.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = udp.WriteTo(buf[:n], addr)
			}
		}()
	}
	fmt.Println("ready")
	select {}
}

func receiveBytes(connection net.Conn) {
	defer connection.Close()
	buf := make([]byte, payloadSize)
	for {
		if _, err := io.ReadFull(connection, buf); err != nil {
			return
		}
		if _, err := connection.Write([]byte{1}); err != nil {
			return
		}
	}
}

type roleStream struct {
	origin       string
	bytes        uint64
	connectionUS int64
	udpRTTUS     []int64
}

type familyResult struct {
	Network     string   `json:"network"`
	OriginBytes []uint64 `json:"originBytes"`
	ConnectUS   []int64  `json:"connectMicroseconds"`
	UDPRTTUS    []int64  `json:"udpRttMicroseconds"`
}

func verifyPolicy() error {
	for _, family := range network {
		for _, index := range []int{99, 2} {
			source := fmt.Sprintf(family.originFormat, index)
			dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: 300 * time.Millisecond}
			conn, err := dialer.Dial(family.name, net.JoinHostPort(family.blockedDestination, port))
			if conn != nil {
				_ = conn.Close()
			}
			if index == 99 && err != nil {
				return fmt.Errorf("native bypass control from %s: %w", source, err)
			}
			if index == 2 {
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					return fmt.Errorf("managed origin %s was not blocked: %v", source, err)
				}
			}
		}
	}
	return nil
}

func measure(warmup, duration time.Duration) error {
	var results []familyResult
	clients := make([]net.Conn, 2*roles)
	streams := make([]roleStream, len(clients))
	errs := make([]error, len(clients))
	var wg sync.WaitGroup
	for f, family := range network {
		remote := net.JoinHostPort(family.destination, port)
		for i := range roles {
			index := f*roles + i
			origin := fmt.Sprintf(family.originFormat, i+2)
			wg.Go(func() {
				dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(origin)}, Timeout: 5 * time.Second}
				start := time.Now()
				conn, err := dialer.Dial(family.name, remote)
				if err != nil {
					errs[index] = fmt.Errorf("TCP from %s: %w", origin, err)
					return
				}
				clients[index] = conn
				streams[index].origin, streams[index].connectionUS = origin, time.Since(start).Microseconds()
			})
		}
	}
	wg.Wait()
	defer func() {
		for _, connection := range clients {
			if connection != nil {
				_ = connection.Close()
			}
		}
	}()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	startWorkers := make(chan struct{})
	var workersReady sync.WaitGroup
	workersReady.Add(len(clients))
	var measureFrom, measureUntil time.Time
	for i, client := range clients {
		wg.Go(func() {
			request, ack := make([]byte, payloadSize), make([]byte, 1)
			workersReady.Done()
			<-startWorkers
			streams[i].bytes, errs[i] = sendBytes(client, request, ack, measureFrom, measureUntil)
		})
	}
	workersReady.Wait()
	measureFrom = time.Now().Add(warmup)
	measureUntil = measureFrom.Add(duration)
	close(startWorkers)
	time.Sleep(time.Until(measureFrom))
	startResources, startErr := readResources(measureFrom)
	time.Sleep(time.Until(measureUntil))
	endResources, endErr := readResources(measureUntil)
	wg.Wait()
	if err := errors.Join(errors.Join(errs...), startErr, endErr); err != nil {
		return err
	}
	for f, family := range network {
		result := familyResult{Network: family.name}
		remote := net.JoinHostPort(family.destination, port)
		for i := range roles {
			stream := &streams[f*roles+i]
			if stream.bytes == 0 {
				return fmt.Errorf("origin %s supplied no acknowledged traffic", stream.origin)
			}
			rtt, err := measureRTT("udp"+family.name[3:], stream.origin, remote)
			if err != nil {
				return err
			}
			result.OriginBytes = append(result.OriginBytes, stream.bytes)
			result.ConnectUS = append(result.ConnectUS, stream.connectionUS)
			result.UDPRTTUS = append(result.UDPRTTUS, rtt...)
		}
		results = append(results, result)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"startedAtUnixMillis": measureFrom.UnixMilli(), "durationNanos": duration.Nanoseconds(),
		"warmupNanos": warmup.Nanoseconds(), "families": results, "resourceStart": startResources, "resourceEnd": endResources,
	})
}

func sendBytes(client net.Conn, request, ack []byte, from, until time.Time) (uint64, error) {
	if err := client.SetDeadline(until); err != nil {
		return 0, err
	}
	var total uint64
	for time.Now().Before(until) {
		if _, err := client.Write(request); err != nil {
			return total, trialError(err)
		}
		if _, err := io.ReadFull(client, ack); err != nil {
			return total, trialError(err)
		}
		if ack[0] != 1 {
			return total, errors.New("invalid receiver acknowledgement")
		}
		acknowledgedAt := time.Now()
		if !acknowledgedAt.Before(until) {
			break
		}
		if !acknowledgedAt.Before(from) {
			total += uint64(len(request))
		}
	}
	return total, nil
}

func trialError(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return nil
	}
	return err
}

func measureRTT(network, origin, remote string) ([]int64, error) {
	dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(origin)}, Timeout: time.Second}
	client, err := dialer.Dial(network, remote)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	var times []int64
	request, response := make([]byte, 64), make([]byte, 64)
	for i := range 4 {
		request[0] = byte(i + 1)
		start := time.Now()
		if err := client.SetDeadline(start.Add(time.Second)); err != nil {
			return nil, err
		}
		if _, err := client.Write(request); err != nil {
			return nil, err
		}
		for {
			n, err := client.Read(response)
			if err != nil {
				var deadline net.Error
				if errors.As(err, &deadline) && deadline.Timeout() {
					times = append(times, -1)
					break
				}
				return nil, fmt.Errorf("UDP echo for %s at datagram %s: %w", origin, strconv.Itoa(i+1), err)
			}
			if n == len(request) && response[0] == request[0] {
				times = append(times, time.Since(start).Microseconds())
				break
			}
		}
	}
	return times, nil
}
