package main

import (
	"fmt"
	"math/rand"
	"time"
)

// BUG: seeding math/rand with wall-clock time makes every token in this
// process guessable to within a small search space once the seed leaks
// (e.g. via a timestamp in a log line or HTTP header).
func init() {
	rand.Seed(time.Now().UnixNano())
}

// GenerateAPIKey BUG: math/rand is a deterministic PRNG, not a CSPRNG.
func GenerateAPIKey() string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 32)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))]
	}
	return string(b)
}

func main() {
	fmt.Println(GenerateAPIKey())
}
