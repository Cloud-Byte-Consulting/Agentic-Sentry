package approval

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
	StatusConsumed Status = "consumed"
)

type Decision string

const (
	DecisionApprove Decision = "approve"
	DecisionDeny    Decision = "deny"
)

var (
	ErrNotFound            = errors.New("approval not found")
	ErrNotPending          = errors.New("approval is not pending")
	ErrNotApproved         = errors.New("approval is not approved")
	ErrAlreadyConsumed     = errors.New("approval already consumed")
	ErrFingerprintMismatch = errors.New("approval fingerprint mismatch")
)

type Request struct {
	TaskRef    string         `json:"task_ref,omitempty"`
	SessionID  string         `json:"session_id"`
	SubjectID  string         `json:"subject_id"`
	ServerName string         `json:"server_name"`
	ToolName   string         `json:"tool_name"`
	Arguments  map[string]any `json:"arguments,omitempty"`
	Reason     string         `json:"reason"`
}

type Resolution struct {
	Decision   Decision `json:"decision"`
	ApproverID string   `json:"approver_id"`
}

type Record struct {
	ID          string         `json:"approval_id"`
	Status      Status         `json:"status"`
	TaskRef     string         `json:"task_ref,omitempty"`
	SessionID   string         `json:"session_id"`
	SubjectID   string         `json:"subject_id"`
	ServerName  string         `json:"server_name"`
	ToolName    string         `json:"tool_name"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	Reason      string         `json:"reason"`
	Fingerprint string         `json:"fingerprint"`
	RequestedAt string         `json:"requested_at"`
	ResolvedAt  string         `json:"resolved_at,omitempty"`
	ConsumedAt  string         `json:"consumed_at,omitempty"`
	ApproverID  string         `json:"approver_id,omitempty"`
}

type Store struct {
	mu      sync.Mutex
	path    string
	records map[string]Record
}

func NewStore(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("approval receipt path is required")
	}
	store := &Store{path: path, records: make(map[string]Record)}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func Fingerprint(request Request) (string, error) {
	canonical := struct {
		TaskRef    string         `json:"task_ref,omitempty"`
		SessionID  string         `json:"session_id"`
		SubjectID  string         `json:"subject_id"`
		ServerName string         `json:"server_name"`
		ToolName   string         `json:"tool_name"`
		Arguments  map[string]any `json:"arguments,omitempty"`
	}{
		TaskRef: request.TaskRef, SessionID: request.SessionID,
		SubjectID: request.SubjectID, ServerName: request.ServerName,
		ToolName: request.ToolName, Arguments: request.Arguments,
	}
	payload, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("marshal approval fingerprint: %w", err)
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func (s *Store) Request(request Request) (Record, error) {
	fingerprint, err := Fingerprint(request)
	if err != nil {
		return Record{}, err
	}
	id, err := newID()
	if err != nil {
		return Record{}, err
	}
	record := Record{
		ID: id, Status: StatusPending, TaskRef: request.TaskRef,
		SessionID: request.SessionID, SubjectID: request.SubjectID,
		ServerName: request.ServerName, ToolName: request.ToolName,
		Arguments: request.Arguments, Reason: request.Reason,
		Fingerprint: fingerprint, RequestedAt: now(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.append(record); err != nil {
		return Record{}, err
	}
	s.records[record.ID] = record
	return record, nil
}

func (s *Store) Resolve(id string, resolution Resolution) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	if record.Status != StatusPending {
		return Record{}, ErrNotPending
	}
	if resolution.ApproverID == "" {
		return Record{}, errors.New("approver id is required")
	}
	switch resolution.Decision {
	case DecisionApprove:
		record.Status = StatusApproved
	case DecisionDeny:
		record.Status = StatusDenied
	default:
		return Record{}, fmt.Errorf("invalid approval decision %q", resolution.Decision)
	}
	record.ApproverID = resolution.ApproverID
	record.ResolvedAt = now()
	if err := s.append(record); err != nil {
		return Record{}, err
	}
	s.records[id] = record
	return record, nil
}

func (s *Store) Consume(id, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[id]
	if !ok {
		return ErrNotFound
	}
	if record.Fingerprint != fingerprint {
		return ErrFingerprintMismatch
	}
	if record.Status == StatusConsumed {
		return ErrAlreadyConsumed
	}
	if record.Status != StatusApproved {
		return ErrNotApproved
	}
	record.Status = StatusConsumed
	record.ConsumedAt = now()
	if err := s.append(record); err != nil {
		return err
	}
	s.records[id] = record
	return nil
}

func (s *Store) Get(id string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[id]
	return record, ok
}

func (s *Store) load() error {
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open approval receipts: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		var record Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return fmt.Errorf("parse approval receipt line %d: %w", line, err)
		}
		if record.ID == "" || record.Fingerprint == "" {
			return fmt.Errorf("invalid approval receipt line %d", line)
		}
		s.records[record.ID] = record
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read approval receipts: %w", err)
	}
	return nil
}

func (s *Store) append(record Record) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create approval receipt directory: %w", err)
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal approval receipt: %w", err)
	}
	file, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open approval receipts: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(append(payload, '\n')); err != nil {
		return fmt.Errorf("write approval receipt: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync approval receipt: %w", err)
	}
	return nil
}

func newID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate approval id: %w", err)
	}
	return "ask_" + hex.EncodeToString(value), nil
}

func now() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}
