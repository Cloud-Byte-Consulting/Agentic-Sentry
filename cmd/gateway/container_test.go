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
	if user[1] == "root" || user[1] == "0" {
		t.Fatalf("final image USER = %q, want non-root", user[1])
	}
}
