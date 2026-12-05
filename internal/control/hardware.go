package control

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// GPU is one graphics card.
type GPU struct {
	Name   string `json:"name"`
	Vendor string `json:"vendor"`
	Driver string `json:"driver"`
	VRAMMB int    `json:"vram_mb,omitempty"`
	Ready  bool   `json:"ready"` // usable for models (CUDA, ROCm or Vulkan)
}

// Suggestion is a model that fits this computer.
type Suggestion struct {
	Name   string  `json:"name"`    // Ollama name
	SizeGB float64 `json:"size_gb"` // download size, about
	Params string  `json:"params"`
	Tools  bool    `json:"tools"` // good at tool calls, which the agents need
	Note   string  `json:"note"`
	Fits   string  `json:"fits"` // "gpu", "cpu" or ""
}

// Hardware describes this computer for choosing models.
type Hardware struct {
	CPU         string       `json:"cpu"`
	Cores       int          `json:"cores"`
	RAMMB       int          `json:"ram_mb"`
	RAMFreeMB   int          `json:"ram_free_mb"`
	DiskFreeGB  float64      `json:"disk_free_gb"`
	GPUs        []GPU        `json:"gpus"`
	Advice      []string     `json:"advice"`
	DriverCmd   string       `json:"driver_cmd,omitempty"`
	Suggestions []Suggestion `json:"suggestions"`
}

// catalog lists well-known Ollama models, smallest first. Sizes are the
// usual 4-bit downloads and are approximate.
var catalog = []Suggestion{
	{Name: "qwen3:0.6b", SizeGB: 0.5, Params: "0.6B", Tools: true, Note: "Tiny and quick; only for simple jobs."},
	{Name: "qwen3:1.7b", SizeGB: 1.4, Params: "1.7B", Tools: true, Note: "Small; weak at tool use."},
	{Name: "llama3.2:3b", SizeGB: 2.0, Params: "3B", Tools: true, Note: "Fast, plain answers."},
	{Name: "qwen3:4b", SizeGB: 2.5, Params: "4B", Tools: true, Note: "Best small choice for the agents."},
	{Name: "gemma3:4b", SizeGB: 3.3, Params: "4B", Tools: false, Note: "Good writing; no tool calls."},
	{Name: "qwen3:8b", SizeGB: 5.2, Params: "8B", Tools: true, Note: "Solid agent model if you have the memory."},
	{Name: "llama3.1:8b", SizeGB: 4.9, Params: "8B", Tools: true, Note: "Well known, reliable tools."},
	{Name: "gemma3:12b", SizeGB: 8.1, Params: "12B", Tools: false, Note: "Strong writing; no tool calls."},
	{Name: "qwen3:14b", SizeGB: 9.3, Params: "14B", Tools: true, Note: "Clearly smarter; needs a GPU to be quick."},
	{Name: "gpt-oss:20b", SizeGB: 14, Params: "20B", Tools: true, Note: "OpenAI's open model; very good with tools."},
	{Name: "qwen3:30b", SizeGB: 19, Params: "30B (3B active)", Tools: true, Note: "Mixture of experts: big brain, fast for its size."},
	{Name: "qwen3:32b", SizeGB: 20, Params: "32B", Tools: true, Note: "Top local quality; needs a large GPU."},
}

// Hardware looks at this computer: processor, memory, disk and graphics.
func (c *Center) Hardware(ctx context.Context) Hardware {
	h := Hardware{Cores: runtime.NumCPU()}
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
				h.CPU = strings.TrimSpace(v)
				break
			}
		}
		f.Close()
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			kb, _ := strconv.Atoi(f[1])
			switch f[0] {
			case "MemTotal:":
				h.RAMMB = kb / 1024
			case "MemAvailable:":
				h.RAMFreeMB = kb / 1024
			}
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs(c.dir, &st) == nil {
		h.DiskFreeGB = float64(st.Bavail) * float64(st.Bsize) / (1 << 30)
	}
	h.GPUs = c.gpus(ctx)

	vram := 0
	for _, g := range h.GPUs {
		if g.Ready && g.VRAMMB > vram {
			vram = g.VRAMMB
		}
		if g.Vendor == "NVIDIA" && !g.Ready {
			h.Advice = append(h.Advice, "Your "+g.Name+" is not used for models: it runs on the open nouveau driver, which has no CUDA. Installing NVIDIA's driver makes local models several times faster.")
			if _, err := exec.LookPath("dnf"); err == nil {
				h.DriverCmd = "sudo dnf install -y akmod-nvidia xorg-x11-drv-nvidia-cuda && sudo reboot"
				h.Advice = append(h.Advice, "On Fedora, run the command below (needs your password, uses the RPM Fusion NVIDIA repository), wait about 5 minutes for the driver to build, then restart. With Secure Boot on, follow RPM Fusion's Secure Boot steps first.")
			} else {
				h.Advice = append(h.Advice, "Install the NVIDIA driver with CUDA using your system's package manager, then restart.")
			}
		}
	}
	if vram == 0 {
		h.Advice = append(h.Advice, "Models run on the processor here, so expect a few words per second. Small models (up to about 4B) are the practical choice.")
	}
	if h.DiskFreeGB < 15 {
		h.Advice = append(h.Advice, "Only "+strconv.Itoa(int(h.DiskFreeGB))+" GB of disk is free. Models take 1 to 20 GB each; delete models you do not use, or free some space, before downloading bigger ones.")
	}
	for _, m := range catalog {
		s := m
		need := m.SizeGB * 1024 * 1.2
		switch {
		case vram > 0 && need <= float64(vram):
			s.Fits = "gpu"
		case need <= float64(h.RAMMB)*0.6:
			s.Fits = "cpu"
		}
		if s.Fits != "" && m.SizeGB < h.DiskFreeGB-2 {
			h.Suggestions = append(h.Suggestions, s)
		}
	}
	return h
}

func (c *Center) gpus(ctx context.Context) []GPU {
	var out []GPU
	nvidia := false
	if _, err := exec.LookPath("nvidia-smi"); err == nil {
		if s, err := c.run(ctx, 5*time.Second, "nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"); err == nil {
			for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
				if n, m, ok := strings.Cut(l, ","); ok {
					mb, _ := strconv.Atoi(strings.TrimSpace(m))
					out = append(out, GPU{Name: strings.TrimSpace(n), Vendor: "NVIDIA", Driver: "nvidia", VRAMMB: mb, Ready: true})
					nvidia = true
				}
			}
		}
	}
	s, err := c.run(ctx, 5*time.Second, "lspci", "-mm")
	if err != nil {
		return out
	}
	mods, _ := os.ReadFile("/proc/modules")
	loaded := func(m string) bool {
		return strings.Contains(string(mods), "\n"+m+" ") || strings.HasPrefix(string(mods), m+" ")
	}
	for _, l := range strings.Split(s, "\n") {
		f := splitQuoted(l)
		if len(f) < 3 || !(strings.Contains(f[0], "VGA") || strings.Contains(f[0], "3D") || strings.Contains(f[0], "Display")) {
			continue
		}
		g := GPU{Name: f[2]}
		switch {
		case strings.Contains(f[1], "NVIDIA"):
			if nvidia {
				continue
			}
			g.Vendor = "NVIDIA"
			if loaded("nouveau") {
				g.Driver = "nouveau"
			}
		case strings.Contains(f[1], "AMD") || strings.Contains(f[1], "ATI"):
			g.Vendor = "AMD"
			if loaded("amdgpu") {
				g.Driver = "amdgpu"
				g.Ready = true // Vulkan or ROCm
			}
		case strings.Contains(f[1], "Intel"):
			g.Vendor = "Intel"
			g.Driver = "i915"
		default:
			g.Vendor = f[1]
		}
		if i := strings.Index(g.Name, "["); i >= 0 && strings.HasSuffix(g.Name, "]") {
			g.Name = g.Name[i+1 : len(g.Name)-1]
		}
		out = append(out, g)
	}
	return out
}

// splitQuoted splits an lspci -mm line into its quoted fields.
func splitQuoted(l string) []string {
	var out []string
	for {
		i := strings.IndexByte(l, '"')
		if i < 0 {
			return out
		}
		l = l[i+1:]
		j := strings.IndexByte(l, '"')
		if j < 0 {
			return out
		}
		out = append(out, l[:j])
		l = l[j+1:]
	}
}
