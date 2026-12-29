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
)

// Filter specifies query criteria for filtering NDJSON audit events.
type Filter struct {
	Query         string
	ExitCode      *int
	Container     string
	AgentID       string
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
	agentID := strings.TrimSpace(f.AgentID)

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
				return nil, fmt.Errorf("line %d: parse event: %w", lineNum, err)
			}

			if (!f.ArtifactsOnly || ev.ArtifactID != "") &&
				(f.ExitCode == nil || ev.ExitCode == *f.ExitCode) &&
				(containerLower == "" || strings.Contains(strings.ToLower(ev.ContainerName), containerLower)) &&
				(agentID == "" || strings.EqualFold(ev.AgentID, agentID)) &&
				(f.Query == "" || matchesQuery(&ev, queryRe, queryLower)) {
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
