package event

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Filter specifies query criteria for filtering NDJSON audit events.
type Filter struct {
	Query         string
	ExitCode      *int
	Container     string
	ArtifactsOnly bool
}

// Query reads logPath and returns all events matching f.
func Query(logPath string, f Filter) ([]Event, error) {
	file, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	defer file.Close()

	var queryRe *regexp.Regexp
	queryLower := strings.ToLower(f.Query)
	if f.Query != "" {
		if re, err := regexp.Compile("(?i)" + f.Query); err == nil {
			queryRe = re
		}
	}
	containerLower := strings.ToLower(f.Container)

	var results []Event
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("line %d: parse event: %w", lineNum, err)
		}

		if f.ArtifactsOnly && ev.ArtifactID == "" {
			continue
		}
		if f.ExitCode != nil && ev.ExitCode != *f.ExitCode {
			continue
		}
		if containerLower != "" && !strings.Contains(strings.ToLower(ev.ContainerName), containerLower) {
			continue
		}
		if f.Query != "" && !matchesQuery(&ev, queryRe, queryLower) {
			continue
		}
		results = append(results, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan log file: %w", err)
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
