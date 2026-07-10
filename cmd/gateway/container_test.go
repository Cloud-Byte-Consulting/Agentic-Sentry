package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestRuntimeImageDeclaresNonRootUser(t *testing.T) {
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}

	stages := strings.Split(string(dockerfile), "\nFROM ")
	runtimeStage := stages[len(stages)-1]
	user := regexp.MustCompile(`(?m)^USER\s+([^\s]+)`).FindStringSubmatch(runtimeStage)
	if len(user) != 2 {
		t.Fatal("final image must declare USER so Kubernetes can enforce runAsNonRoot")
	}
	if !regexp.MustCompile(`^[1-9][0-9]*:[1-9][0-9]*$`).MatchString(user[1]) {
		t.Fatalf("final image USER = %q, want numeric non-root UID:GID", user[1])
	}
}
