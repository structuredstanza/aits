package event

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
)

// Filter specifies query criteria for filtering NDJSON audit events.
type Filter struct {
	Query         string
	ExitCode      *int
	Container     string
	AgentID       string
	ArtifactsOnly bool
}

// FilterMatcher is a precompiled Filter for matching events in memory or while streaming.
type FilterMatcher struct {
	filter         Filter
	queryRe        *regexp.Regexp
	queryLower     string
	containerLower string
	agentID        string
}

// NewFilterMatcher precompiles f for repeated event matching.
func NewFilterMatcher(f Filter) *FilterMatcher {
	var queryRe *regexp.Regexp
	if f.Query != "" {
		if re, err := regexp.Compile("(?i)" + f.Query); err == nil {
			queryRe = re
		}
	}
	return &FilterMatcher{
		filter:         f,
		queryRe:        queryRe,
		queryLower:     strings.ToLower(f.Query),
		containerLower: strings.ToLower(f.Container),
		agentID:        strings.TrimSpace(f.AgentID),
	}
}

// Match reports whether ev satisfies the compiled Filter.
func (m *FilterMatcher) Match(ev *Event) bool {
	return (!m.filter.ArtifactsOnly || ev.ArtifactID != "") &&
		(m.filter.ExitCode == nil || ev.ExitCode == *m.filter.ExitCode) &&
		(m.containerLower == "" || strings.Contains(strings.ToLower(ev.ContainerName), m.containerLower)) &&
		(m.agentID == "" || strings.EqualFold(ev.AgentID, m.agentID)) &&
		(m.filter.Query == "" || matchesQuery(ev, m.queryRe, m.queryLower))
}

// Query reads logPath under a shared flock and returns all valid events matching f,
// skipping corrupt lines gracefully with a warning.
func Query(logPath string, f Filter) ([]Event, error) {
	file, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	defer file.Close()

	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_SH); err != nil {
		return nil, fmt.Errorf("flock log file: %w", err)
	}
	defer syscall.Flock(int(file.Fd()), syscall.LOCK_UN)

	matcher := NewFilterMatcher(f)

	var results []Event
	reader := bufio.NewReaderSize(file, 64*1024)

	lineNum := 0
	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("read log file: %w", readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		lineNum++
		line := bytes.TrimSpace(rawLine)
		if len(line) > 0 {
			var ev Event
			if err := json.Unmarshal(line, &ev); err != nil {
				fmt.Fprintf(os.Stderr, "aits-trace: warning: skipping corrupt log line %d: %v\n", lineNum, err)
				if errors.Is(readErr, io.EOF) {
					break
				}
				continue
			}

			if matcher.Match(&ev) {
				results = append(results, ev)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	return results, nil
}

func matchesQuery(ev *Event, re *regexp.Regexp, lower string) bool {
	fields := []string{
		ev.RawCommand,
		ev.ResolvedCommand,
		ev.CWD,
		ev.ContainerName,
		ev.ArtifactID,
		ev.EventID,
		ev.OperatorHostUser,
		ev.AgentID,
	}
	for _, field := range fields {
		if re != nil {
			if re.MatchString(field) {
				return true
			}
		} else if strings.Contains(strings.ToLower(field), lower) {
			return true
		}
	}
	return false
}
