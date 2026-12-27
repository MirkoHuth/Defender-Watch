package main

// Merkmale eines Zugriffs
const (
	fCreate  = 1 << iota // neu angelegt
	fDelete              // gelöscht
	fRename              // umbenannt oder verschoben
	fDenied              // Windows hat den Zugriff verweigert
	fMapped              // über Speicherabbild gelesen, ohne Mengenangabe
	fBusy                // Datei war gesperrt
	fDir                 // Ordner
	fReplace             // vorhandener Inhalt verworfen
)

// Access fasst zusammen, was ein Prozess innerhalb eines Takts mit einer
// Datei gemacht hat.
type Access struct {
	PID           uint32
	Proc          string // Programmpfad, falls beim Start mitgelesen
	Path          string
	From          string // alter Pfad beim Umbenennen
	Opens         uint32
	Reads, Writes uint32
	RB, WB        uint64
	Flags         uint16
}

type ProcInfo struct {
	Path     string
	Name     string
	Services []string
}

type FileInfo struct {
	Desc, Company, Icon string
	Signed              int // 0 ungeprüft, 1 gültig, 2 keine Signatur, 3 ungültig
}

type Drive struct {
	Name  string `json:"name"` // C:
	Label string `json:"label"`
	Kind  string `json:"kind"` // fixed, removable, network, cd
	Free  uint64 `json:"free"`
	Total uint64 `json:"total"`
}

// DefProc: ein Prozess von Defender mit seinen Zählern seit dem Start.
type DefProc struct {
	PID  uint32
	Name string
	CPU  uint64 // Rechenzeit in 100 ns
	Read uint64
	Mem  uint64
}

type KV struct {
	K string `json:"k"`
	V string `json:"v"`
}

// RawEvent ist ein Eintrag aus „Windows Defender/Operational“.
type RawEvent struct {
	Rec  int64
	Code int
	Time int64
	Data []KV
	Msg  string // Text von Windows, nur bei Nummern ohne eigene Erklärung
}

type Excl struct {
	Kind  string `json:"kind"` // path, process, extension, ip
	Value string `json:"value"`
	Risk  string `json:"risk,omitempty"`
}

type AsrRule struct {
	ID   string `json:"id"`
	Mode int    `json:"mode"` // 0 aus, 1 blockieren, 2 nur melden, 6 warnen
	Name string `json:"name"`
}

// Status ist der Zustand von Defender, wie ihn Windows meldet.
type Status struct {
	OK         bool      `json:"ok"`
	Why        string    `json:"why"`
	At         int64     `json:"at"`
	Mode       string    `json:"mode"` // Normal, Passive Mode, Not running …
	Service    bool      `json:"service"`
	AV         bool      `json:"av"`
	RTP        bool      `json:"rtp"`
	Behavior   bool      `json:"behavior"`
	IOAV       bool      `json:"ioav"`
	NIS        bool      `json:"nis"`
	Tamper     bool      `json:"tamper"`
	Engine     string    `json:"engine"`
	Platform   string    `json:"platform"`
	Sig        string    `json:"sig"`
	SigTime    int64     `json:"sigTime"`
	Quick      int64     `json:"quick"`
	Full       int64     `json:"full"`
	Maps       int       `json:"maps"`
	Pua        int       `json:"pua"`
	Cfa        int       `json:"cfa"`
	NetProt    int       `json:"netprot"`
	CpuLimit   int       `json:"cpuLimit"`
	ASR        []AsrRule `json:"asr"`
	Excl       []Excl    `json:"excl"`
	ExclHidden bool      `json:"exclHidden"`
}

type MeasRow struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
	Total int64  `json:"total"` // Prüfdauer in Mikrosekunden
	Max   int64  `json:"max"`
}

// Report ist das Ergebnis der Leistungsaufzeichnung von Defender.
type Report struct {
	Time  int64     `json:"time"`
	Secs  int       `json:"secs"`
	Files []MeasRow `json:"files"`
	Procs []MeasRow `json:"procs"`
	Exts  []MeasRow `json:"exts"`
}

// Platform kapselt alles, was vom Betriebssystem kommt. Es gibt eine
// Windows-Umsetzung und eine Simulation (Demo-Modus, Tests).
type Platform interface {
	Info() map[string]any
	Start(events func([]RawEvent)) (warnings []string)
	Stop()
	Drain() []Access // Zugriffe seit dem letzten Aufruf
	Checks() []Check // Prüfungen laut Engine seit dem letzten Aufruf
	Stats() (events, lost uint64)
	Load() []DefProc
	CPUs() int
	Status() Status
	Measure(secs int, dir string) (Report, error)
	Proc(pid uint32) ProcInfo
	File(path string) FileInfo
	Drives() []Drive
	OpenPath(path string) error
	OpenSecurity() error
	Autostart() bool
	SetAutostart(on bool) error
}
