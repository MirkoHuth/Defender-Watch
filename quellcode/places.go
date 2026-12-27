package main

import (
	"path"
	"strings"
)

// Place ist ein Ordner, wie ihn ein Mensch nennen würde.
type Place struct {
	Zone string // personal, ext, apps, system
	Name string
	Root string
}

var vendors = map[string]bool{"microsoft": true, "google": true, "packages": true, "programs": true, "mozilla": true, "bravesoftware": true, "nvidia corporation": true, "jetbrains": true, "adobe": true, "package cache": false}

func isDrive(s string) bool { return len(s) == 2 && s[1] == ':' }

func join(p []string) string { return strings.Join(p, `\`) }

// placeOf ordnet einen Pfad einem Ordner und einer Zone zu. ext nennt die
// Buchstaben von Wechsel- und Netzlaufwerken.
func placeOf(p string, ext map[string]bool) Place {
	if strings.HasPrefix(p, `\\`) {
		s := strings.SplitN(p[2:], `\`, 3)
		r := `\\` + join(s[:min(2, len(s))])
		return Place{"ext", r, r}
	}
	c := strings.Split(p, `\`)
	if !isDrive(c[0]) {
		return Place{"system", c[0], c[0]}
	}
	if len(c) == 1 {
		return Place{"system", c[0] + " (raw disk access)", c[0]}
	}
	l := strings.Split(strings.ToLower(p), `\`)
	dirs := len(c) - 2 // Ordner zwischen Laufwerk und Datei
	if ext[strings.ToUpper(c[0])] {
		if dirs == 0 {
			return Place{"ext", c[0] + `\`, c[0] + `\`}
		}
		return Place{"ext", join(c[:2]), join(c[:2])}
	}
	if dirs == 0 {
		switch l[1] {
		case "pagefile.sys", "swapfile.sys", "hiberfil.sys":
			return Place{"system", "Windows memory files", c[0] + `\`}
		}
		return Place{"personal", c[0] + `\`, c[0] + `\`}
	}
	for i := 1; i <= dirs && i < 7; i++ {
		if (l[i] == "temp" || l[i] == "tmp") && (i == 1 || l[1] == "windows" || l[1] == "users" && i > 2) {
			return Place{"apps", "Temporary files", join(c[:i+1])}
		}
	}
	switch l[1] {
	case "windows":
		if dirs >= 2 {
			switch l[2] {
			case "system32", "winsxs", "syswow64", "prefetch", "servicing", "fonts", "installer", "softwaredistribution", "logs", "assembly":
				return Place{"system", `Windows\` + c[2], join(c[:3])}
			}
		}
		return Place{"system", "Windows", join(c[:2])}
	case "$recycle.bin":
		return Place{"personal", "Recycle Bin " + c[0], join(c[:2])}
	case "system volume information", "recovery", "$winreagent", "perflogs", "boot", "efi":
		return Place{"system", c[1], join(c[:2])}
	case "program files", "program files (x86)":
		if dirs < 2 {
			return Place{"apps", c[1], join(c[:2])}
		}
		if l[2] == "windowsapps" && dirs >= 3 {
			return Place{"apps", strings.SplitN(c[3], "_", 2)[0], join(c[:4])}
		}
		if vendors[l[2]] && dirs >= 3 {
			return Place{"apps", c[2] + " " + c[3], join(c[:4])}
		}
		return Place{"apps", c[2], join(c[:3])}
	case "programdata":
		if dirs < 2 {
			return Place{"apps", "ProgramData", join(c[:2])}
		}
		if vendors[l[2]] && dirs >= 3 {
			return Place{"apps", c[2] + " " + c[3] + " data", join(c[:4])}
		}
		return Place{"apps", c[2] + " data", join(c[:3])}
	case "users":
		if dirs < 3 {
			if dirs == 2 && !strings.HasPrefix(l[3], "ntuser") {
				return Place{"personal", c[2] + " (user folder)", join(c[:3])}
			}
			return Place{"system", "User profile", join(c[:min(3, dirs+1)])}
		}
		if l[3] == "appdata" {
			if dirs < 5 {
				return Place{"apps", "AppData", join(c[:4])}
			}
			if vendors[l[5]] && dirs >= 6 {
				n := c[6]
				if l[5] == "packages" {
					n = strings.SplitN(n, "_", 2)[0]
				} else if l[5] != "programs" {
					n = c[5] + " " + n
				}
				return Place{"apps", n + " data", join(c[:7])}
			}
			return Place{"apps", c[5] + " data", join(c[:6])}
		}
		if strings.HasPrefix(l[3], ".") {
			return Place{"apps", c[3], join(c[:4])}
		}
		return Place{"personal", c[3], join(c[:4])}
	}
	n := min(dirs+1, 3)
	switch l[1] {
	case "steamlibrary", "games", "epic games", "xboxgames", "gog games", "riot games", "ollama":
		return Place{"apps", join(c[:n]), join(c[:n])}
	}
	return Place{"personal", join(c[:n]), join(c[:n])}
}

func extOf(p string) string {
	return strings.ToLower(path.Ext(p[strings.LastIndexByte(p, '\\')+1:]))
}

var kinds = map[string]string{}

func init() {
	for k, l := range map[string]string{
		"Document":      ".doc .docx .odt .rtf .txt .pdf .md .xls .xlsx .ods .csv .ppt .pptx .odp .one .epub .tex .pages .numbers",
		"Picture":       ".jpg .jpeg .png .gif .bmp .tif .tiff .webp .heic .raw .cr2 .nef .arw .dng .svg .psd .xcf .ai",
		"Video":         ".mp4 .mkv .avi .mov .wmv .webm .m4v",
		"Audio":         ".mp3 .flac .wav .ogg .m4a .aac .wma .opus",
		"Mail":          ".pst .ost .eml .msg .mbox",
		"Archive":       ".zip .7z .rar .tar .gz .xz .bz2 .iso .cab .vhd .vhdx .vmdk .bak",
		"Program":       ".exe .dll .sys .msi .scr .com .ocx .cpl .drv .mui .node",
		"Script":        ".bat .cmd .ps1 .psm1 .vbs .js .wsf .hta .lnk .reg",
		"Code":          ".go .py .c .cpp .h .hpp .cs .java .kt .ino .ts .tsx .jsx .rs .html .css .php .rb .sh .json .xml .yaml .yml .toml .pyc .o .obj",
		"Database":      ".db .sqlite .sqlite3 .db-wal .db-shm .db-journal .sqlite-wal .sqlite-shm .mdb .accdb .edb .ldb .kdbx .sst",
		"Log":           ".log .etl .evtx .trace",
		"Temporary":     ".tmp .temp .part .crdownload .cache .pf",
		"Settings":      ".ini .cfg .conf .config .dat .manifest .lst .pref",
		"Font":          ".ttf .otf .woff .woff2 .ttc .fon",
		"3D or CAD":     ".stl .step .stp .3mf .dxf .dwg .f3d .obj3d .blend",
		"AI model":      ".gguf .safetensors .onnx .pt .bin",
		"Security keys": ".pem .key .pfx .p12 .crt .cer .ppk",
	} {
		for _, e := range strings.Fields(l) {
			kinds[e] = k
		}
	}
}

func kindOf(p string) string {
	if k := kinds[extOf(p)]; k != "" {
		return k
	}
	return ""
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func dirName(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[:i]
	}
	return p
}

// under prüft, ob p die Datei oder etwas im Ordner root ist (beide klein).
func under(p, root string) bool {
	root = strings.TrimRight(root, `\`)
	return p == root || strings.HasPrefix(p, root) && len(p) > len(root) && p[len(root)] == '\\'
}
