package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/miekg/dns"
)

// Запит A може повернути і CNAME, і кінцеві адреси в одній відповіді.
func queryA(ctx context.Context, name, server string) (map[string][]dns.RR, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(name, dns.TypeA)
	client := dns.Client{Net: "udp"}
	reply, _, err := client.ExchangeContext(ctx, msg, server)
	if err == nil && reply.Truncated {
		client.Net = "tcp"
		reply, _, err = client.ExchangeContext(ctx, msg, server)
	}
	if err != nil {
		return nil, err
	}
	if reply.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS: %s (rcode %d)", dns.RcodeToString[reply.Rcode], reply.Rcode)
	}

	records := make(map[string][]dns.RR)
	for _, rr := range reply.Answer {
		if rr.Header().Class == dns.ClassINET {
			owner := dns.CanonicalName(rr.Header().Name)
			records[owner] = append(records[owner], rr)
		}
	}
	return records, nil
}

func lookup(hostname, server string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// current рухається ланцюжком CNAME. hostname зберігає початкове ім’я.
	current := dns.CanonicalName(hostname)
	seen := make(map[string]bool)
	var records map[string][]dns.RR
	for len(seen) < 32 {
		if seen[current] {
			return nil, fmt.Errorf("цикл CNAME на %s", current)
		}
		seen[current] = true
		if len(records[current]) == 0 {
			var err error
			records, err = queryA(ctx, current, server)
			if err != nil {
				return nil, err
			}
		}

		var ips []string
		var alias string
		for _, rr := range records[current] {
			switch record := rr.(type) {
			case *dns.A:
				ips = append(ips, record.A.String())
			case *dns.CNAME:
				alias = dns.CanonicalName(record.Target)
			}
		}
		if len(ips) > 0 {
			return ips, nil
		}
		if alias == "" {
			return nil, fmt.Errorf("немає A-запису для %s", current)
		}
		current = alias
	}
	return nil, fmt.Errorf("задовгий ланцюжок CNAME для %s", hostname)
}

func readNames(domain, filename string) ([]string, error) {
	if filename == "" {
		return []string{domain}, nil
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var names []string
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		name := strings.TrimSpace(scanner.Text())
		if name == "" {
			continue
		}
		fqdn := dns.Fqdn(name)
		if _, ok := dns.IsDomainName(fqdn); !ok || !dns.IsSubDomain(dns.Fqdn(domain), fqdn) {
			return nil, fmt.Errorf("%s:%d: вкажи повне ім’я в домені %s", filename, line, domain)
		}
		names = append(names, name)
	}
	return names, scanner.Err()
}

type result struct {
	ips []string
	err error
}

func main() {
	log.SetFlags(0)
	domain := flag.String("domain", "", "доменне ім’я для перевірки")
	filename := flag.String("wordlist", "", "файл із повними іменами в цьому домені, по одному на рядок")
	workers := flag.Int("c", 4, "кількість одночасних запитів")
	server := flag.String("server", "8.8.8.8:53", "адреса DNS-сервера з портом")
	flag.Parse()
	if _, ok := dns.IsDomainName(dns.Fqdn(*domain)); !ok || *domain == "" || *workers < 1 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	names, err := readNames(*domain, *filename)
	if err != nil {
		log.Fatal(err)
	}

	results := make([]result, len(names))
	jobs := make(chan int)
	var workersDone sync.WaitGroup
	for range min(*workers, len(names)) {
		workersDone.Go(func() {
			for i := range jobs {
				results[i].ips, results[i].err = lookup(names[i], *server)
			}
		})
	}
	for i := range names {
		jobs <- i
	}
	close(jobs)
	workersDone.Wait()

	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	exitCode := 0
	for i, r := range results {
		if r.err != nil {
			log.Printf("%s: %v", names[i], r.err)
			exitCode = 1
			continue
		}
		for _, ip := range r.ips {
			if _, err := fmt.Fprintf(out, "%s\t%s\n", names[i], ip); err != nil {
				log.Fatal(err)
			}
		}
	}
	if err := out.Flush(); err != nil {
		log.Fatal(err)
	}
	os.Exit(exitCode)
}
