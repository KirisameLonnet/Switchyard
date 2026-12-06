package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "serve" {
		serve()
		return
	}
	if len(os.Args) != 5 {
		panic("query ADDRESS udp|tcp NAME")
	}
	address, protocol, name := os.Args[2], os.Args[3], os.Args[4]
	for _, family := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		request := dnsmessage.Message{Header: dnsmessage.Header{ID: 110, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: family, Class: dnsmessage.ClassINET}}}
		raw, err := request.Pack()
		must(err)
		conn, err := net.DialTimeout(protocol, address, 3*time.Second)
		must(err)
		must(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		if protocol == "tcp" {
			raw = append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)
		}
		_, err = conn.Write(raw)
		must(err)
		buffer := make([]byte, 4096)
		var n int
		if protocol == "tcp" {
			var prefix uint16
			must(binary.Read(conn, binary.BigEndian, &prefix))
			if prefix > uint16(len(buffer)) {
				panic("oversized DNS message")
			}
			n, err = io.ReadFull(conn, buffer[:prefix])
		} else {
			n, err = conn.Read(buffer)
		}
		must(err)
		conn.Close()
		var answer dnsmessage.Message
		must(answer.Unpack(buffer[:n]))
		if !answer.Response || answer.ID != request.ID || answer.RCode != dnsmessage.RCodeSuccess || len(answer.Answers) != 1 {
			panic(fmt.Sprintf("DNS response rcode=%v answers=%d", answer.RCode, len(answer.Answers)))
		}
		var ip netip.Addr
		switch value := answer.Answers[0].Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(value.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(value.AAAA)
		default:
			panic("unexpected DNS answer type")
		}
		fmt.Printf("DNS_RESULT %s %s %s %s %s\n", address, protocol, name, family, ip)
	}
}

func serve() {
	listener, err := net.ListenPacket("udp4", "198.51.100.1:15353")
	must(err)
	defer listener.Close()
	buffer := make([]byte, 4096)
	for {
		n, client, err := listener.ReadFrom(buffer)
		must(err)
		var response dnsmessage.Message
		if response.Unpack(buffer[:n]) != nil || len(response.Questions) != 1 {
			continue
		}
		q := response.Questions[0]
		header := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 5}
		var record dnsmessage.ResourceBody
		switch q.Type {
		case dnsmessage.TypeA:
			record = &dnsmessage.AResource{A: netip.MustParseAddr("203.0.113.90").As4()}
		case dnsmessage.TypeAAAA:
			record = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8:90::90").As16()}
		}
		response.Response = true
		response.RecursionAvailable = true
		if record != nil {
			response.Answers = []dnsmessage.Resource{{Header: header, Body: record}}
		}
		body, err := response.Pack()
		must(err)
		_, err = listener.WriteTo(body, client)
		must(err)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
