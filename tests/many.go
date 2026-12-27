// Goroutines, HTTP, another program and a bad pointer: what asks most of the engine in Go.
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

func main() {
	var wait sync.WaitGroup
	var lock sync.Mutex
	sum := 0
	for i := range 200 {
		wait.Go(func() {
			made := make([]byte, 20000)
			made[5] = 1
			time.Sleep(time.Millisecond)
			lock.Lock()
			defer lock.Unlock()
			sum += i
		})
	}
	wait.Wait()
	fmt.Println(runtime.GOARCH, sum)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "web")
	}))
	for range 50 {
		answer, err := http.Get(server.URL)
		if err != nil {
			panic(err)
		}
		body, _ := io.ReadAll(answer.Body)
		answer.Body.Close()
		if string(body) != "web" {
			panic(string(body))
		}
	}
	out, err := exec.Command("echo", "son").Output()
	fmt.Println(string(out[:3]), err)
	func() {
		defer func() { fmt.Println(recover() != nil) }()
		var nothing *int
		*nothing = 1
	}()
	runtime.GC()
	fmt.Println("end")
}
