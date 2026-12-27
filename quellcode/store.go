package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Settings struct {
	Theme     string  `json:"theme"`  // auto, hell, dunkel
	Notify    string  `json:"notify"` // aus, wichtig, alles
	Tray      bool    `json:"tray"`
	LoadCores float64 `json:"loadCores"` // 0 = nie
	SigDays   int     `json:"sigDays"`
	ExclWarn  bool    `json:"exclWarn"`
	ListMin   int     `json:"listMin"`
	KeepDays  int     `json:"keepDays"`
}

type Alert struct {
	ID     int64  `json:"id"`
	Time   int64  `json:"time"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
	Sev    int    `json:"sev"` // 0 Info, 1 Hinweis, 2 Warnung, 3 Kritisch
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Advice string `json:"advice"`
	Key    string `json:"path"`
	File   string `json:"file"`
	Rec    int64  `json:"rec,omitempty"`
	Read   bool   `json:"read"`
	Dedup  string `json:"dedup"`
}

type Usage map[string][3]uint64 // Schlüssel → [Prüfungen, Bytes, Dauer in µs]

// Hour: Last von Defender in einer Stunde.
type Hour struct {
	CPU    float64 `json:"cpu"` // Rechenzeit in Sekunden
	Files  uint64  `json:"files"`
	Bytes  uint64  `json:"bytes"`
	Dur    uint64  `json:"dur"` // Prüfdauer in µs
	Apps   Usage   `json:"apps"`
	Places Usage   `json:"places"`
}

type State struct {
	Version  int               `json:"version"`
	Born     int64             `json:"born"`
	Settings Settings          `json:"settings"`
	Names    map[string]string `json:"names"` // Programmpfad → Name
	Alerts   []*Alert          `json:"alerts"`
	Hours    map[int64]*Hour   `json:"hours"`
	LastEv   int64             `json:"lastEv"` // jüngster bereits gemeldeter Protokolleintrag
	Meas     *Report           `json:"meas,omitempty"`
	NextID   int64             `json:"nextId"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func (s *Store) path() string { return filepath.Join(s.dir, "state.json") }

func (s *Store) Load() *State {
	st := &State{}
	b, err := os.ReadFile(s.path())
	if err == nil && json.Unmarshal(b, st) != nil {
		// Beschädigte Datei nicht überschreiben, sondern zur Seite legen
		_ = os.Rename(s.path(), s.path()+".defekt-"+time.Now().Format("20060102-150405"))
		st = &State{}
	}
	if st.Version == 0 {
		st.Version = 2
		st.Born = time.Now().Unix()
		st.LastEv = st.Born
		st.Settings = Settings{Theme: "auto", Notify: "wichtig", Tray: true, LoadCores: 1, SigDays: 3, ExclWarn: true, ListMin: 10, KeepDays: 31}
	}
	if st.Version == 1 { // Schwelle war vorher ein Anteil am ganzen PC
		st.Version, st.Settings.LoadCores = 2, 1
	}
	if st.Names == nil {
		st.Names = map[string]string{}
	}
	if st.Hours == nil {
		st.Hours = map[int64]*Hour{}
	}
	return st
}

func (s *Store) Save(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.MkdirAll(s.dir, 0o755)
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}
