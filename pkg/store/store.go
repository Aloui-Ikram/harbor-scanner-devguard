package store

import (
	"sync"
)

// JobStatus represents the current state of a scan job.
type JobStatus int

const (
	JobPending  JobStatus = iota // scan goroutine is running
	JobFinished                  // report is ready
	JobFailed                    // scan ended with an error
)

// Job holds the state of a single scan request.
// Report and SBOMReport are stored as any to avoid import cycles.
type Job struct {
	Status     JobStatus
	Report     any    // *harbor.HarborVulnerabilityReport
	SBOMReport any    // *harbor.HarborSbomReport
	Error      string
}

// Store is a thread-safe in-memory store keyed by scan_request_id.
type Store struct {
	mu   sync.RWMutex
	jobs map[string]*Job
}

func New() *Store {
	return &Store{
		jobs: make(map[string]*Job),
	}
}

// Create registers a new pending job. Called when POST /scan is accepted.
func (s *Store) Create(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs[id] = &Job{Status: JobPending}
}

// Complete stores finished reports for the given scan ID.
func (s *Store) Complete(id string, report, sbomReport any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j, ok := s.jobs[id]; ok {
		j.Status = JobFinished
		j.Report = report
		j.SBOMReport = sbomReport
	}
}

// Fail marks a job as failed with an error message.
func (s *Store) Fail(id string, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j, ok := s.jobs[id]; ok {
		j.Status = JobFailed
		j.Error = errMsg
	}
}

// Get retrieves a job by scan_request_id. Returns nil if not found.
func (s *Store) Get(id string) *Job {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jobs[id]
}
