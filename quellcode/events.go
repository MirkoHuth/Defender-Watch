package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Ev ist ein Protokolleintrag in verständlicher Sprache.
type Ev struct {
	Rec    int64  `json:"rec"`
	Code   int    `json:"code"`
	T      int64  `json:"t"`
	Cat    string `json:"cat"` // threat, block, scan, update, setting, health
	Sev    int    `json:"sev"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	File   string `json:"file,omitempty"`
	App    string `json:"app,omitempty"`
	Threat string `json:"threat,omitempty"`
	Minor  bool   `json:"minor,omitempty"`
	Dur    int64  `json:"dur,omitempty"` // Scandauer in Sekunden
	Data   []KV   `json:"data,omitempty"`
	scan   string
	excl   *Excl
	exclOn bool
}

// get sucht ein Feld. Verweise wie „%%805“ löst nur die Ereignisanzeige auf,
// deshalb gelten sie hier als leer.
func (r *RawEvent) get(names ...string) string {
	for _, n := range names {
		for _, d := range r.Data {
			if strings.EqualFold(d.K, n) {
				if v := strings.TrimSpace(d.V); v != "" && !strings.HasPrefix(v, "%%") {
					return v
				}
			}
		}
	}
	return ""
}

func (r *RawEvent) num(names ...string) int64 {
	n, _ := strconv.ParseInt(r.get(names...), 0, 64)
	return n
}

// cleanTarget macht aus „containerfile:_C:\a.zip; file:_C:\a.zip->b.exe“ den
// ersten lesbaren Pfad.
func cleanTarget(s string) string {
	best := ""
	for _, p := range strings.Split(s, "; ") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), ":_")
		if !ok {
			v = strings.TrimSpace(p)
		}
		if v != "" && (best == "" || k == "file") {
			best = v
			if k == "file" {
				break
			}
		}
	}
	return best
}

// filePart liefert die Datei auf der Platte, ohne den Teil im Archiv.
func filePart(s string) string {
	s, _, _ = strings.Cut(s, "->")
	if len(s) > 3 && s[1] == ':' && s[2] == '\\' || strings.HasPrefix(s, `\\`) {
		return s
	}
	return ""
}

func appName(p string) string {
	if p == "" || strings.EqualFold(p, "Unknown") || strings.EqualFold(p, "Unbekannt") {
		return ""
	}
	return baseName(p)
}

var asrNames = map[string]string{
	"56a863a9-875e-4185-98a7-b882c64b5ce5": "Vulnerable signed drivers",
	"7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": "Adobe Reader starting other programs",
	"d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Office starting other programs",
	"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Stealing passwords from Windows (LSASS)",
	"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Programs from e-mail and webmail",
	"01443614-cd74-433a-b99e-2ecdc07bfc25": "Rare or unknown programs",
	"5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Obfuscated scripts",
	"d3e037e1-3eb8-44c8-a917-57927947596d": "Scripts starting downloaded programs",
	"3b576869-a4ec-4529-8536-b80a7769e899": "Office creating programs",
	"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Office injecting code",
	"26190899-1602-49e8-8b27-eb1d0a1ce869": "Outlook starting other programs",
	"e6db77e5-3df2-4cf1-b95a-636979351e5b": "Persistence through WMI",
	"d1e49aac-8f56-4280-b9ba-993a6d77406c": "Remote commands through PsExec and WMI",
	"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Untrusted programs from USB drives",
	"92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Office macros using Windows functions",
	"c1db55ab-c21a-4637-bb3f-a12568109d35": "Ransomware protection",
	"33ddedf1-c6e0-47cb-833e-de6133960387": "Restarting in safe mode",
	"c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb": "Copied or fake system tools",
	"a8f5898e-1dc8-49a9-9878-85004b8a61e6": "Web shells on servers",
}

func asrName(id string) string {
	if n := asrNames[strings.ToLower(strings.Trim(id, "{} "))]; n != "" {
		return n
	}
	return "Rule " + id
}

func dur(s int64) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%d s", s)
	case s < 3600:
		return fmt.Sprintf("%d min", (s+30)/60)
	}
	return fmt.Sprintf("%d h %d min", s/3600, s%3600/60)
}

func (r *RawEvent) scanKind() string {
	switch r.num("Scan Parameters Index") {
	case 1:
		return "Quick scan"
	case 2:
		return "Full scan"
	case 3:
		return "Custom scan"
	}
	l := strings.ToLower(r.get("Scan Parameters"))
	switch {
	case strings.Contains(l, "quick") || strings.Contains(l, "schnell"):
		return "Quick scan"
	case strings.Contains(l, "full") || strings.Contains(l, "vollst"):
		return "Full scan"
	}
	return "Scan"
}

// exclFrom liest eine Ausnahme aus „HKLM\…\Exclusions\Paths\C:\Ordner = 0x0“.
func exclFrom(v string) *Excl {
	l := strings.ToLower(v)
	i := strings.Index(l, `\exclusions\`)
	if i < 0 {
		return nil
	}
	rest := v[i+len(`\exclusions\`):]
	k, val, ok := strings.Cut(rest, `\`)
	if !ok {
		return nil
	}
	if j := strings.LastIndex(val, " ="); j >= 0 {
		val = val[:j]
	}
	val = strings.TrimSpace(val)
	kind := map[string]string{"paths": "path", "processes": "process", "extensions": "extension", "temporarypaths": "path", "ipaddresses": "ip"}[strings.ToLower(k)]
	if kind == "" || val == "" {
		return nil
	}
	x := newExcl(kind, val)
	return &x
}

var exclKind = map[string]string{"path": "folder or file", "process": "program", "extension": "file type", "ip": "network address"}

func newExcl(kind, val string) Excl { return Excl{kind, val, exclRisk(kind, val)} }

// exclRisk nennt den Grund, warum eine Ausnahme besonders weit reicht.
func exclRisk(kind, val string) string {
	l := strings.ToLower(strings.TrimRight(strings.TrimSpace(val), `\*`))
	switch kind {
	case "extension":
		switch strings.TrimLeft(l, "*.") {
		case "exe", "dll", "sys", "scr", "com", "msi", "bat", "cmd", "ps1", "vbs", "js", "hta", "lnk", "jar", "":
			return "Files of this type can contain malware, and Defender ignores all of them."
		}
	case "process":
		switch baseName(l) {
		case "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "explorer.exe", "svchost.exe":
			return "Malware likes to work through this Windows tool. Defender no longer checks any file it opens."
		}
	case "path":
		c := strings.Split(l, `\`)
		switch {
		case len(l) <= 3 && strings.Contains(l, ":"):
			return "The whole drive is excluded."
		case len(c) == 2 && (c[1] == "windows" || c[1] == "users" || c[1] == "programdata" || c[1] == "program files" || c[1] == "program files (x86)"), len(c) == 3 && c[1] == "users":
			return "This covers a large part of the PC."
		case strings.HasSuffix(l, `\temp`) || strings.HasSuffix(l, `\tmp`) || strings.HasSuffix(l, `\downloads`) || strings.HasSuffix(l, `\appdata`) || strings.HasSuffix(l, `\appdata\local`) || strings.HasSuffix(l, `\appdata\roaming`) || strings.HasSuffix(l, `\users\public`) || l == "%temp%":
			return "New malware usually lands in this folder first."
		}
	}
	return ""
}

func settingName(v string) string {
	v, _, _ = strings.Cut(v, " =")
	if i := strings.Index(strings.ToLower(v), `windows defender\`); i >= 0 {
		v = v[i+len(`windows defender\`):]
	}
	return strings.TrimSpace(v)
}

func settingVal(v string) string {
	_, x, ok := strings.Cut(v, " = ")
	if !ok {
		return ""
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(x), 0, 64); err == nil {
		return strconv.FormatInt(n, 10)
	}
	return strings.TrimSpace(x)
}

// switches: Einstellungen, die den Schutz unmittelbar betreffen. Der Wert 1
// schaltet bei „Disable…“ ab, bei „Enable…“ ein.
var switches = map[string]string{
	"disablerealtimemonitoring":         "Real-time protection",
	"disablebehaviormonitoring":         "Behavior monitoring",
	"disableioavprotection":             "Download check",
	"disableonaccessprotection":         "Checking files on access",
	"disablescriptscanning":             "Script check",
	"disableantispyware":                "Defender",
	"disableantivirus":                  "Defender",
	"enablenetworkprotection":           "Network protection",
	"enablecontrolledfolderaccess":      "Folder protection",
	"puaprotection":                     "Protection against unwanted apps",
	"spynetreporting":                   "Cloud protection",
	"disableblockatfirstseen":           "Blocking unknown files at first sight",
	"disableintrusionpreventionsystem":  "Network inspection",
	"disablearchivescanning":            "Archive check",
	"disableremovabledrivescanning":     "Checking USB drives",
	"disablescanningnetworkfiles":       "Checking network files",
	"disablerealtimemonitoringoverride": "Real-time protection",
}

func (ev *Ev) setting(r *RawEvent) {
	ev.Cat = "setting"
	o, n := r.get("Old Value"), r.get("New Value")
	if x := exclFrom(n); x != nil {
		ev.excl, ev.exclOn = x, true
		ev.Sev, ev.Title = 2, "Exclusion added: "+x.Value
		ev.Text = "Defender no longer checks this " + exclKind[x.Kind] + "."
		if x.Kind == "process" {
			ev.Text = "Defender no longer checks files that this program opens."
		}
		if x.Risk != "" {
			ev.Sev = 3
			ev.Text += " " + x.Risk
		}
		return
	}
	if x := exclFrom(o); x != nil {
		ev.excl = x
		ev.Title, ev.Text = "Exclusion removed: "+x.Value, "Defender checks this "+exclKind[x.Kind]+" again."
		return
	}
	v := n
	if v == "" {
		v = o
	}
	name := settingName(v)
	key := strings.ToLower(name[strings.LastIndexByte(name, '\\')+1:])
	if l, ok := switches[key]; ok {
		if n == "" && strings.HasPrefix(key, "disable") { // Schalter entfernt: Schutz gilt wieder
			ev.Title, ev.Text = l+" turned on", "The setting that turned it off was removed."
			return
		}
		val := settingVal(n)
		off := val == "0" || n == ""
		if strings.HasPrefix(key, "disable") {
			off = !off
		}
		if off {
			ev.Sev, ev.Title, ev.Text = 1, l+" turned off", "The Defender setting "+name+" was changed."
			if key == "disablerealtimemonitoring" || key == "disableantispyware" || key == "disableantivirus" {
				ev.Sev = 2
			}
		} else if val == "2" && !strings.HasPrefix(key, "disable") && key != "spynetreporting" {
			ev.Title, ev.Text = l+" only reports", "It logs violations and does not block them."
		} else {
			ev.Title, ev.Text = l+" turned on", "The Defender setting "+name+" was changed."
		}
		return
	}
	ev.Minor = true
	ev.Title, ev.Text = "Internal setting changed", name
	if name == "" {
		ev.Text = "Defender adjusted one of its own settings."
	}
}

// explain übersetzt einen Protokolleintrag. ok ist falsch, wenn die Nummer
// unbekannt ist. Dann erscheint der Eintrag trotzdem, nur ohne Erklärung.
func explain(r RawEvent) (Ev, bool) {
	ev := Ev{Rec: r.Rec, Code: r.Code, T: r.Time, Data: r.Data}
	proc := r.get("Process Name")
	path := cleanTarget(r.get("Path", "Target Commandline", "Destination"))
	th := r.get("Threat Name")
	by := ""
	if n := appName(proc); n != "" {
		ev.App = proc
		by = " Program involved: " + n + "."
	}
	threat := func() {
		ev.Cat, ev.Threat, ev.File = "threat", th, filePart(path)
		if th == "" {
			th = "a threat"
		}
	}
	where := ""
	if path != "" {
		where = " Location: " + path + "."
	}
	errText := strings.TrimSpace(strings.TrimSuffix(r.get("Error Description"), "."))
	if errText != "" {
		errText = " Windows says: " + errText + "."
	}
	switch r.Code {
	case 1000, 1001, 1002, 1003, 1004, 1005:
		ev.Cat, ev.scan = "scan", r.get("Scan ID")
		k := r.scanKind()
		ev.Dur = r.num("Scan Time Hours")*3600 + r.num("Scan Time Minutes")*60 + r.num("Scan Time Seconds")
		took := ""
		if ev.Dur > 0 {
			took = "Took " + dur(ev.Dur) + "."
		}
		switch r.Code {
		case 1000:
			ev.Title, ev.Text = k+" started", "Defender is looking through the PC."
		case 1001:
			ev.Title, ev.Text = k+" finished", took
		case 1002:
			ev.Title, ev.Text = k+" stopped early", took+" It was cancelled, or the PC was needed for something else."
		case 1003:
			ev.Title, ev.Minor = k+" paused", true
		case 1004:
			ev.Title, ev.Minor = k+" resumed", true
		case 1005:
			ev.Sev, ev.Title, ev.Text = 1, k+" failed", strings.TrimSpace(errText)
		}
		ev.Text = strings.TrimSpace(ev.Text)
	case 1006, 1015, 1116:
		threat()
		ev.Sev = 2
		if s := r.num("Severity ID"); s >= 4 || s == 0 {
			ev.Sev = 3
		}
		ev.Title, ev.Text = "Found "+th, strings.TrimSpace(where+by)
		if r.Code == 1015 {
			ev.Title = "Suspicious behavior: " + th
		}
	case 1007, 1117:
		threat()
		ev.Sev = 1
		act := map[int64]string{1: "Cleaned", 2: "Quarantined", 3: "Removed", 6: "Allowed", 8: "Left to you", 9: "No action taken", 10: "Blocked"}[r.num("Action ID")]
		if act == "" {
			act = "Dealt with"
		}
		ev.Title, ev.Text = act+": "+th, strings.TrimSpace(where+by)
		if n := r.num("Action ID"); n == 6 || n == 9 {
			ev.Sev = 2
			ev.Text = strings.TrimSpace("The file can still be active." + where + by)
		}
		if errc := r.num("Error Code"); errc != 0 && r.get("Error Code") != "0x00000000" {
			ev.Sev = 2
			ev.Text += errText
		}
	case 1008, 1118, 1119:
		threat()
		ev.Sev = 3
		ev.Title = "Could not remove " + th
		ev.Text = strings.TrimSpace(where + by + errText)
	case 1009:
		threat()
		ev.Sev, ev.Title, ev.Text = 1, "Restored from quarantine: "+th, strings.TrimSpace(where)
	case 1010, 1012, 1014:
		threat()
		ev.Sev = 1
		ev.Title, ev.Text = "Quarantine or history could not be changed", strings.TrimSpace(errText)
	case 1011:
		threat()
		ev.Title = "Deleted from quarantine: " + th
	case 1013:
		ev.Cat, ev.Title, ev.Text, ev.Minor = "health", "Old detection history removed", "Defender does this automatically after some time.", true
	case 1120:
		ev.Cat, ev.Title, ev.Minor = "threat", "Fingerprint of a detected file recorded", true
	case 1121, 1122, 1129, 1131, 1132, 1133, 1134:
		ev.Cat, ev.File = "block", filePart(path)
		n := asrName(r.get("ID"))
		ev.Sev, ev.Title = 1, "Attack rule blocked "+orThing(appName(proc))
		if r.Code == 1122 || r.Code == 1132 || r.Code == 1134 {
			ev.Sev, ev.Title = 0, "Attack rule would have blocked "+orThing(appName(proc))
		}
		if r.Code == 1129 {
			ev.Title = "You allowed what an attack rule had blocked"
		}
		ev.Text = "Rule: " + n + "." + where
	case 1123, 1127, 1124, 1128:
		ev.Cat, ev.File = "block", filePart(path)
		ev.Sev, ev.Title = 1, "Folder protection stopped "+orThing(appName(proc))
		if r.Code == 1124 || r.Code == 1128 {
			ev.Sev, ev.Title = 0, "Folder protection would have stopped "+orThing(appName(proc))
		}
		ev.Text = "It tried to change " + path + "."
		if path == "" {
			ev.Text = "It tried to change a protected folder."
		}
	case 1125, 1126:
		ev.Cat = "block"
		ev.Sev, ev.Title = 1, "Dangerous address blocked"
		if r.Code == 1125 {
			ev.Sev, ev.Title = 0, "Dangerous address would have been blocked"
		}
		ev.Text = strings.TrimSpace(where + by)
	case 1152:
		ev.Cat, ev.Title, ev.Text, ev.Minor = "health", "Defender started", "", true
	case 1150, 1151:
		ev.Cat, ev.Title, ev.Text, ev.Minor = "health", "Health report", "Defender is running normally.", true
	case 2000:
		ev.Cat, ev.Title = "update", "Virus definitions updated"
		a, b := r.get("Previous security intelligence Version", "Previous Signature Version"), r.get("Current security intelligence Version", "Current Signature Version")
		if b != "" {
			ev.Text = "Version " + b
			if a != "" {
				ev.Text += ", previously " + a
			}
			ev.Text += "."
		}
	case 2001, 2003, 2012, 2021, 2041:
		ev.Cat, ev.Sev, ev.Title, ev.Text = "update", 1, "Update failed", strings.TrimSpace("Defender tries again by itself."+errText)
	case 2002:
		ev.Cat, ev.Title = "update", "Scan engine updated"
		if v := r.get("Current Engine Version"); v != "" {
			ev.Text = "Version " + v + "."
		}
	case 2004, 2005, 2006, 2007, 2042:
		ev.Cat, ev.Sev, ev.Title, ev.Text = "update", 1, "Problem with an update", strings.TrimSpace(errText)
	case 2010, 2011, 2013, 2014, 2020, 2030, 2031, 2040:
		ev.Cat, ev.Title, ev.Text, ev.Minor = "update", "Quick update from the cloud", "Defender loaded or discarded definitions for a single new file.", true
	case 3002:
		ev.Cat, ev.Sev, ev.Title, ev.Text = "health", 2, "Part of real-time protection failed", strings.TrimSpace(r.get("Feature Name")+errText)
	case 3007:
		ev.Cat, ev.Title, ev.Text = "health", "Real-time protection recovered", "A part that had failed works again."
	case 5000:
		ev.Cat, ev.Title = "setting", "Real-time protection turned on"
	case 5001:
		ev.Cat, ev.Sev, ev.Title, ev.Text = "setting", 3, "Real-time protection turned off", "New files and programs are not checked while it is off."
	case 5004:
		ev.Cat, ev.Title, ev.Text, ev.Minor = "setting", "Real-time protection adjusted", r.get("Feature Name"), true
	case 5007:
		ev.setting(&r)
	case 5008:
		ev.Cat, ev.Sev, ev.Title, ev.Text = "health", 2, "The scan engine crashed", strings.TrimSpace("Defender restarts it by itself."+errText)
	case 5009:
		ev.Cat, ev.Title = "setting", "Spyware check turned on"
	case 5010:
		ev.Cat, ev.Sev, ev.Title = "setting", 3, "Spyware check turned off"
	case 5011:
		ev.Cat, ev.Title = "setting", "Virus check turned on"
	case 5012:
		ev.Cat, ev.Sev, ev.Title = "setting", 3, "Virus check turned off"
	case 5013:
		ev.Cat, ev.Sev, ev.Title = "block", 1, "Tamper protection stopped a change"
		ev.Text = strings.TrimSpace("Someone or something tried to change a Defender setting. " + settingName(r.get("Value", "New Value")))
	case 5100, 5101:
		ev.Cat, ev.Sev, ev.Title = "health", 2, "This Defender version is out of support"
	default:
		ev.Cat, ev.Minor, ev.Title, ev.Text = "health", true, fmt.Sprintf("Other entry (number %d)", r.Code), "Open it to see the original data."
		if m := firstLine(r.Msg); m != "" {
			ev.Title = m
			ev.Text = fmt.Sprintf("Text from Windows, event number %d.", r.Code)
		}
		return ev, false
	}
	return ev, true
}

// firstLine kürzt den Text von Windows auf seine erste Aussage.
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if u := []rune(l); len(u) > 140 {
				l = strings.TrimSpace(string(u[:140])) + "…"
			}
			return l
		}
	}
	return ""
}

func orThing(s string) string {
	if s == "" {
		return "a program"
	}
	return s
}
