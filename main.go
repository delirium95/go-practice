package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
)

type Person struct {
	Name string
	Age  int
}

func (p *Person) SayHello() {
	fmt.Printf("Hello, %s!\n", p.Name)
}

type Friend interface {
	SayHello()
}

func Greet(f Friend) {
	f.SayHello()
}

func strlen(s string, c chan int) {
	c <- len(s)
}

type error interface {
	Error() string
}

type MyError string

func (e MyError) Error() string {
	return string(e)
}

func foo() error {
	return errors.New("Some error occured")
}

type Foo struct {
	Bar string `xml:"id,attr"`
	Baz string `xml:"parent>child"`
}

func worker(ports chan int, wg *sync.WaitGroup) {
	for p := range ports {
		fmt.Println(p)
		wg.Done()
	}
}

func main() {
	var guy = new(Person)
	guy.Name = "Dave"
	guy.Age = 15
	Greet(guy)
	nums := []int{2, 4, 6, 8}
	for idx, val := range nums {
		fmt.Println(idx, val)
	}

	c := make(chan int)
	go strlen("Salutations", c)
	go strlen("World", c)
	x, y := <-c, <-c
	fmt.Println(x, y, x+y)

	if err := foo(); err != nil {

	}

	f := Foo{"Munich", "Berlin"}

	b, _ := json.Marshal(f)
	fmt.Println(string(b))
	json.Unmarshal(b, &f)

	_, err := net.Dial("tcp", "scanme.nmap.org:80")

	if err == nil {
		fmt.Println("Connection successful")
	}

	var wg sync.WaitGroup

	for i := 1; i <= 65535; i++ {
		wg.Add(1)
		go func(j int) {
			defer wg.Done()
			address := fmt.Sprintf("127.0.0.1:%d", j)
			conn, err := net.Dial("tcp", address)
			if err != nil {
				return
			}
			conn.Close()
			fmt.Printf("%d open\n", j)
		}(i)
	}
	wg.Wait()

	ports := make(chan int, 100)
	var wg1 sync.WaitGroup
	for i := 0; i <= 1024; i++ {
		go worker(ports, &wg1)
	}
	for i := 1; i <= 1024; i++ {
		wg1.Add(1)
		ports <- i
	}
	wg1.Wait()
	close(ports)
}
