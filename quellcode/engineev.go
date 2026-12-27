package main

import (
	"encoding/binary"
	"strings"
	"sync"
)

// Die Defender-Engine meldet jede Echtzeitprüfung selbst („StreamScanRequest“
// von „Microsoft-Antimalware-Engine“). Dieselbe Quelle nutzt das Messwerkzeug
// von Microsoft. Aufbau ab Version 1: Id, Path, Process, Reason, ThreadTime, PID.

const (
	evScanStart = 5
	evScanStop  = 6
)

// Check ist eine abgeschlossene Prüfung.
type Check struct {
	PID    uint32
	Proc   string // Programm, das die Datei benutzt hat
	Path   string
	Reason uint32
	Dur    uint64 // Mikrosekunden
	Timed  bool   // Beginn wurde mitgelesen
}

type scanTracker struct {
	mu    sync.Mutex
	open  map[uint32]uint64 // Id → Beginn in 100 ns
	done  []Check
	total uint64
	bad   uint64 // Aufbau nicht verstanden
}

func cutW(d []byte) (string, []byte, bool) {
	for i := 0; i+1 < len(d); i += 2 {
		if d[i] == 0 && d[i+1] == 0 {
			return wstr(d[:i+2]), d[i+2:], true
		}
	}
	return "", nil, false
}

func parseScan(d []byte) (id uint32, c Check, ok bool) {
	le := binary.LittleEndian
	if len(d) < 6 {
		return
	}
	id = le.Uint32(d)
	path, rest, ok := cutW(d[4:])
	if !ok {
		return id, c, false
	}
	c.Path = path
	proc, rest, ok := cutW(rest)
	if !ok {
		return id, c, path != "" // ältere Fassung ohne Programm
	}
	c.Proc = proc
	if len(rest) >= 4 {
		c.Reason = le.Uint32(rest)
	}
	if len(rest) >= 16 {
		c.PID = le.Uint32(rest[12:])
	}
	return id, c, path != ""
}

// Event wertet ein Ereignis aus. t ist die Zeit in 100 ns.
func (s *scanTracker) Event(id uint16, t uint64, d []byte) {
	if id != evScanStart && id != evScanStop {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, c, ok := parseScan(d)
	if !ok {
		s.bad++
		return
	}
	if s.open == nil {
		s.open = map[uint32]uint64{}
	}
	if id == evScanStart {
		if len(s.open) > 20000 { // Ende verpasst: von vorn anfangen
			s.open = map[uint32]uint64{}
		}
		s.open[n] = t
		return
	}
	if from, ok := s.open[n]; ok {
		delete(s.open, n)
		c.Timed = true
		if t > from {
			c.Dur = (t - from) / 10
		}
	}
	s.total++
	if len(s.done) < 100000 {
		s.done = append(s.done, c)
	}
}

func (s *scanTracker) drain() []Check {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.done
	s.done = nil
	return l
}

// noFile: Defender prüft auch Skripte und Speicherinhalte, die keine Datei sind.
func noFile(p string) bool {
	return !(len(p) > 2 && p[1] == ':' && p[2] == '\\') && !strings.HasPrefix(p, `\\`) && !strings.HasPrefix(p, "Volume ")
}
