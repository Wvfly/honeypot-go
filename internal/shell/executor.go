package shell

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math/rand/v2"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot-go/internal/event"
	"honeypot-go/internal/vfs"
	"honeypot-go/internal/vnet"
)

// Executor 命令执行器：解析命令串并仿真执行，输出与真实系统相似的结果。
// M2 支持：完整 shell 语法（引号/通配符/命令替换/管道/重定向）+ 虚拟网络命令。
type Executor struct {
	fs       *vfs.FileSystem
	bus      *event.Bus
	hostname string
	logger   *slog.Logger
	vnet     *vnet.VNet

	// 会话级状态（跨 Execute 保留）：上次退出码、命令历史。
	// 由 sessionID 隔离，锁保护；会话关闭时经 RemoveSession 清理防内存泄漏。
	stMu   sync.Mutex
	states map[string]*sessionState

	// 会话 cwd 快照：供 vnet 的 wget/curl 落盘解析相对路径。
	cwdMu  sync.Mutex
	cwdMap map[string]string

	// 会话级伪进程表：& 后台命令注册进来，jobs/kill/pkill 查询与清理。
	procsMu sync.Mutex
	procs   map[string][]bgProc
}

// bgProc 伪后台进程（本仿真不真起 goroutine，同步执行完后登记一条记录）
type bgProc struct {
	pid int
	cmd string
}

func (e *Executor) addBgProc(sessionID, cmd string) int {
	e.procsMu.Lock()
	defer e.procsMu.Unlock()
	pid := 5000 + len(e.procs[sessionID])*7 + (int(sessionPidNumber(sessionID)) % 500)
	e.procs[sessionID] = append(e.procs[sessionID], bgProc{pid: pid, cmd: cmd})
	return pid
}

func (e *Executor) listBgProcs(sessionID string) []bgProc {
	e.procsMu.Lock()
	defer e.procsMu.Unlock()
	return append([]bgProc(nil), e.procs[sessionID]...)
}

// killBgProc 按 PID 或 %N 作业号终止，返回是否命中
func (e *Executor) killBgProc(sessionID, target string) bool {
	e.procsMu.Lock()
	defer e.procsMu.Unlock()
	procs := e.procs[sessionID]
	idx := -1
	if strings.HasPrefix(target, "%") {
		n, err := strconv.Atoi(target[1:])
		if err == nil && n >= 1 && n <= len(procs) {
			idx = n - 1
		}
	} else if pid, err := strconv.Atoi(target); err == nil {
		for i, p := range procs {
			if p.pid == pid {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return false
	}
	e.procs[sessionID] = append(procs[:idx], procs[idx+1:]...)
	return true
}

// killBgByName 按命令名匹配终止，返回终止的个数
func (e *Executor) killBgByName(sessionID, name string) int {
	e.procsMu.Lock()
	defer e.procsMu.Unlock()
	procs := e.procs[sessionID]
	var kept []bgProc
	n := 0
	for _, p := range procs {
		if strings.Contains(p.cmd, name) {
			n++
		} else {
			kept = append(kept, p)
		}
	}
	e.procs[sessionID] = kept
	return n
}

// sessionPidNumber 把字符串会话 PID 转回整数（用于生成稳定的伪进程号）
func sessionPidNumber(sessionID string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(sessionID))
	return h.Sum32()
}

// sessionState 单个会话的跨命令状态
type sessionState struct {
	lastCode int
	history  []string
	user     Identity          // 登录身份（SetUser 写入；零值表示未绑定，按 root 处理）
	vars     map[string]string // export/unset 维护的会话变量，变量展开时优先于内置环境
	aliases  map[string]string // alias/unalias 维护的命令别名，execOne 执行前展开
}

// getVar 读取会话变量（存在且非空值才命中；空值变量视为已设置但取值为空）
func (e *Executor) getVar(sessionID, name string) (string, bool) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	if st := e.states[sessionID]; st != nil {
		v, ok := st.vars[name]
		return v, ok
	}
	return "", false
}

// setVar 设置会话变量
func (e *Executor) setVar(sessionID, name, value string) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	st := e.states[sessionID]
	if st == nil {
		st = &sessionState{}
		e.states[sessionID] = st
	}
	if st.vars == nil {
		st.vars = map[string]string{}
	}
	st.vars[name] = value
}

// unsetVars 删除会话变量
func (e *Executor) unsetVars(sessionID string, names ...string) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	if st := e.states[sessionID]; st != nil {
		for _, n := range names {
			delete(st.vars, n)
		}
	}
}

// allVars 返回会话变量快照（供 env 命令输出）
func (e *Executor) allVars(sessionID string) map[string]string {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	st := e.states[sessionID]
	if st == nil || len(st.vars) == 0 {
		return nil
	}
	out := make(map[string]string, len(st.vars))
	for k, v := range st.vars {
		out[k] = v
	}
	return out
}

// getAlias 读取命令别名
func (e *Executor) getAlias(sessionID, name string) (string, bool) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	if st := e.states[sessionID]; st != nil {
		v, ok := st.aliases[name]
		return v, ok
	}
	return "", false
}

// setAlias 设置命令别名
func (e *Executor) setAlias(sessionID, name, value string) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	st := e.states[sessionID]
	if st == nil {
		st = &sessionState{}
		e.states[sessionID] = st
	}
	if st.aliases == nil {
		st.aliases = map[string]string{}
	}
	st.aliases[name] = value
}

// unsetAliases 删除命令别名
func (e *Executor) unsetAliases(sessionID string, names ...string) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	if st := e.states[sessionID]; st != nil {
		for _, n := range names {
			delete(st.aliases, n)
		}
	}
}

// allAliases 返回别名快照（供 alias 无参列出）
func (e *Executor) allAliases(sessionID string) map[string]string {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	st := e.states[sessionID]
	if st == nil || len(st.aliases) == 0 {
		return nil
	}
	out := make(map[string]string, len(st.aliases))
	for k, v := range st.aliases {
		out[k] = v
	}
	return out
}

// execCtx 单次 Execute 的执行上下文：承载会话 ID、命令替换/子 shell 嵌套深度、
// 上次退出码与 shell PID。每次 Execute 独立创建，仅在同一 goroutine 内同步使用。
type execCtx struct {
	sessionID string
	depth     int
	lastCode  int
	pid       string
	user      Identity // 当前执行身份：默认为会话登录用户，sudo 提权时为 root
}

// maxCmdSubstDepth 命令替换/子 shell 最大嵌套深度：防深嵌套展开耗尽栈与 CPU。
const maxCmdSubstDepth = 32

// Result 一次命令执行的结果
type Result struct {
	Output []byte
	Code   int
}

// New 创建执行器
func New(fs *vfs.FileSystem, bus *event.Bus, hostname string, logger *slog.Logger) *Executor {
	e := &Executor{
		fs:       fs,
		bus:      bus,
		hostname: hostname,
		logger:   logger,
		vnet:     vnet.New(bus, logger),
		states:   map[string]*sessionState{},
		cwdMap:   map[string]string{},
		procs:    map[string][]bgProc{},
	}
	// wget/curl 下载内容落盘到虚拟文件系统（经 WriteFile 的父目录可写/大小上限校验）
	e.vnet.SetDownload(e.fs.WriteFile, e.cwdFor)
	return e
}

// cwdFor 返回某会话最近一次执行的 cwd（供 vnet 下载落盘解析相对路径）
func (e *Executor) cwdFor(sessionID string) string {
	e.cwdMu.Lock()
	defer e.cwdMu.Unlock()
	return e.cwdMap[sessionID]
}

// setCWD 记录会话当前 cwd（Execute 入口调用，覆盖旧值）
func (e *Executor) setCWD(sessionID, cwd string) {
	e.cwdMu.Lock()
	defer e.cwdMu.Unlock()
	e.cwdMap[sessionID] = cwd
}

// maxSessionHistory 单会话命令历史上限：防会话长期运行导致内存无限增长
const maxSessionHistory = 200

// RemoveSession 清理会话级状态（lastCode/history/cwd），会话关闭时调用
func (e *Executor) RemoveSession(sessionID string) {
	e.stMu.Lock()
	delete(e.states, sessionID)
	e.stMu.Unlock()
	e.cwdMu.Lock()
	delete(e.cwdMap, sessionID)
	e.cwdMu.Unlock()
	e.procsMu.Lock()
	delete(e.procs, sessionID)
	e.procsMu.Unlock()
}

// AddHistory 追加一条命令到会话历史（去空、去连续重复、超上限丢弃最旧）
func (e *Executor) AddHistory(sessionID, cmd string) {
	if strings.TrimSpace(cmd) == "" {
		return
	}
	e.stMu.Lock()
	defer e.stMu.Unlock()
	st := e.states[sessionID]
	if st == nil {
		st = &sessionState{}
		e.states[sessionID] = st
	}
	if len(st.history) > 0 && st.history[len(st.history)-1] == cmd {
		return
	}
	if len(st.history) >= maxSessionHistory {
		st.history = st.history[1:]
	}
	st.history = append(st.history, cmd)
}

// History 返回会话命令历史的拷贝
func (e *Executor) History(sessionID string) []string {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	if st := e.states[sessionID]; st != nil {
		return append([]string(nil), st.history...)
	}
	return nil
}

// ClearHistory 清空会话历史展示缓冲（供 `history -c` 使用）。只影响 history
// 命令展示给攻击者的内容；不影响审计侧记录，见调用处注释。
func (e *Executor) ClearHistory(sessionID string) {
	e.stMu.Lock()
	defer e.stMu.Unlock()
	if st := e.states[sessionID]; st != nil {
		st.history = nil
	}
}

// sessionPid 基于会话 ID 生成稳定的伪 shell PID（1000~60000），跨命令一致、会话间不同
func sessionPid(sessionID string) string {
	h := fnv.New32a()
	h.Write([]byte(sessionID))
	return strconv.Itoa(int(h.Sum32()%49000) + 2000)
}

// maxOutputSize 单命令合并输出上限：防 cat 大文件 / 命令叠加把输出缓冲、channel 写入与 ttyrec 录制撑爆
const maxOutputSize = 8 << 20 // 8 MiB

// truncSuffix 输出截断时追加的提示
var truncSuffix = []byte("\n...(output truncated)\n")

// limitOutput 将输出截断到 maxOutputSize，超出部分丢弃并在末尾追加提示
func limitOutput(out []byte) []byte {
	if len(out) <= maxOutputSize {
		return out
	}
	truncated := make([]byte, maxOutputSize+len(truncSuffix))
	copy(truncated, out[:maxOutputSize])
	copy(truncated[maxOutputSize:], truncSuffix)
	return truncated
}

// capOut 中间输出软上限：多命令串联（; && || |）时 out 会逐段累积传给下一条命令，
// 若不截断，N 段命令可把 out 撑到 N×8MiB 才在最外层 limitOutput 截断，造成内存放大。
// 语义与 limitOutput 一致（保留前缀），但不追加提示（最外层统一加），且仅在超限时复制。
func capOut(out []byte) []byte {
	if len(out) <= maxOutputSize {
		return out
	}
	return out[:maxOutputSize]
}

// simDelay 仿真命令执行耗时：按命令类别给毫秒级随机延迟。
// 上限固定（重命令 250ms / 常规 80ms / 轻命令 25ms），防大量命令导致 CPU 与交互排队膨胀。
func simDelay(bin string) {
	maxMs := 25
	switch bin {
	case "find", "du", "grep", "egrep", "fgrep", "awk", "sed", "sort",
		"tar", "gzip", "gunzip", "apt", "apt-get", "yum", "dnf", "make",
		"useradd", "adduser", "userdel", "usermod":
		maxMs = 250
	case "cat", "head", "tail", "wc", "file", "stat", "ps", "top", "free", "df",
		"mount", "ifconfig", "ip", "route", "netstat", "ss", "wget", "curl",
		"traceroute", "ping", "dig", "nslookup", "host", "python", "python3",
		"perl", "php", "ruby", "java", "git", "ssh", "scp", "rsync",
		"crontab", "passwd", "systemctl", "service", "iptables", "ip6tables", "ufw":
		maxMs = 80
	}
	if maxMs > 0 {
		time.Sleep(time.Duration(rand.IntN(maxMs)+1) * time.Millisecond)
	}
}

// Execute 执行一段命令串（可含 ; && || | $()），返回最终 exit code 与合并输出。
// 返回执行后的新 cwd（支持 cd 状态变更）。
func (e *Executor) Execute(sessionID, cwd, raw string) (string, Result) {
	return e.executeDepth(sessionID, cwd, raw, 0)
}

// executeDepth 带嵌套深度的执行入口：sudo 等内部重入通过 depth 复用
// maxCmdSubstDepth 上限，防止 sudo sudo ... 无限递归耗尽栈与 CPU。
func (e *Executor) executeDepth(sessionID, cwd, raw string, depth int) (string, Result) {
	return e.executeAs(sessionID, cwd, raw, depth, e.identityFor(sessionID))
}

// executeAs 以指定身份执行：sudo 传 root；bash -c / python -c 等嵌套执行沿用父 ctx 的身份，
// 避免 `sudo bash -c id` 内层又退回登录用户。
func (e *Executor) executeAs(sessionID, cwd, raw string, depth int, user Identity) (string, Result) {
	ctx := &execCtx{sessionID: sessionID, pid: sessionPid(sessionID), depth: depth, user: user}
	e.setCWD(sessionID, cwd)

	start := time.Now()
	var (
		newCwd string
		code   int
		output []byte
		ok     bool
	)
	e.stMu.Lock()
	if st := e.states[sessionID]; st != nil {
		ctx.lastCode = st.lastCode
	}
	e.stMu.Unlock()
	newCwd, code, output, ok = e.runAST(ctx, cwd, raw)
	if !ok {
		// AST 解析失败（非常规语法），fallback 到旧的轻量解析
		newCwd, code, output = e.runSequence(ctx, cwd, raw)
	}
	output = limitOutput(output)
	// 回写会话级上次退出码，供下一条命令的 $? 使用
	e.stMu.Lock()
	st := e.states[sessionID]
	if st == nil {
		st = &sessionState{}
		e.states[sessionID] = st
	}
	st.lastCode = code
	e.stMu.Unlock()
	res := Result{Output: output, Code: code}

	e.bus.Publish(event.New(event.TypeCommandExecuted, map[string]any{
		"session_id":     sessionID,
		"command":        raw,
		"cwd":            cwd,
		"exit_code":      code,
		"duration_ms":    time.Since(start).Milliseconds(),
		"output_preview": preview(output),
	}))
	return newCwd, res
}

// runSequence 按 ; 和 && / || 拆分执行序列，返回新 cwd
func (e *Executor) runSequence(ctx *execCtx, cwd, raw string) (string, int, []byte) {
	var out []byte
	code := 0
	for _, seg := range splitTopLevel(raw, ';') {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		cwd, code, out = e.runAndOr(ctx, cwd, seg, out)
		out = capOut(out) // 中间软上限：防多段命令 out 无限累积放大内存
	}
	return cwd, code, out
}

func (e *Executor) runAndOr(ctx *execCtx, cwd, seg string, out []byte) (string, int, []byte) {
	tokens := splitLogical(seg)
	if len(tokens) == 0 {
		return cwd, 0, out
	}
	code := 0
	for _, t := range tokens {
		cmd := strings.TrimSpace(t.cmd)
		if cmd == "" {
			continue
		}
		var c int
		cwd, c, out = e.execPipeline(ctx, cwd, cmd, out)
		out = capOut(out) // 中间软上限：防 &&/|| 链 out 无限累积放大内存
		if t.op == "&&" && c != 0 {
			return cwd, c, out
		}
		if t.op == "||" && c == 0 {
			return cwd, 0, out
		}
		code = c
	}
	return cwd, code, out
}

func (e *Executor) execPipeline(ctx *execCtx, cwd, cmd string, out []byte) (string, int, []byte) {
	cmds := splitTopLevel(cmd, '|')
	if len(cmds) == 1 {
		args := tokenize(strings.TrimSpace(cmds[0]))
		if len(args) == 0 {
			return cwd, 0, out
		}
		return e.execOne(ctx, cwd, args, out)
	}
	// 管道：M1 简化——按顺序执行，合并输出
	code := 0
	for _, c := range cmds {
		args := tokenize(strings.TrimSpace(c))
		if len(args) == 0 {
			continue
		}
		cwd, code, out = e.execOne(ctx, cwd, args, out)
	}
	return cwd, code, out
}

// execOne 执行单条命令，返回新 cwd
func (e *Executor) execOne(ctx *execCtx, cwd string, args []string, out []byte) (string, int, []byte) {
	bin := args[0]
	// 支持 /bin/ls 这类带路径形式
	if i := strings.LastIndex(bin, "/"); i >= 0 {
		bin = bin[i+1:]
	}
	rest := args[1:]

	// M2: 虚拟网络命令（ping/curl/wget/nc 等），仿真出站、记录目标
	normArgs := append([]string{bin}, rest...)
	if ob, code, handled := e.vnet.Exec(ctx.sessionID, normArgs); handled {
		return cwd, code, append(out, ob...)
	}

	// 仿真命令执行耗时：真实 shell 每条命令都有可感知延迟，随机等待使交互节奏更逼真
	simDelay(bin)

	switch bin {
	case "cd":
		if len(rest) == 0 {
			// 无参数 cd 回到当前用户家目录（家目录不存在则原地不动）
			if home := ctx.user.Home; e.fs.IsDir(home) {
				return home, 0, out
			}
			return cwd, 0, out
		}
		target := rest[0]
		if !strings.HasPrefix(target, "/") {
			target = joinPath(cwd, target)
		}
		if !e.fs.IsDir(target) {
			return cwd, 1, append(out, []byte("bash: cd: "+rest[0]+": No such file or directory\n")...)
		}
		return target, 0, out
	case "pwd":
		return cwd, 0, append(out, []byte(cwd+"\n")...)
	case "echo":
		line := strings.Join(rest, " ")
		if len(rest) == 0 || rest[0] != "-n" {
			line += "\n"
		} else {
			line = strings.Join(rest[1:], " ")
		}
		return cwd, 0, append(out, []byte(line)...)
	case "printf":
		return cwd, 0, append(out, e.printf(rest)...)
	case "hostname":
		// hostname -I / -i 显示本机仿真 IP（与 ifconfig/ip addr/arp 一致）
		if len(rest) == 1 && (rest[0] == "-I" || rest[0] == "-i" || rest[0] == "--all-ip-addresses") {
			return cwd, 0, append(out, []byte("10.0.2.15\n")...)
		}
		return cwd, 0, append(out, []byte(e.hostname+"\n")...)
	case "whoami":
		return cwd, 0, append(out, []byte(ctx.user.Name+"\n")...)
	case "id":
		return cwd, 0, append(out, e.idCmd(ctx.user, rest)...)
	case "date":
		return cwd, 0, append(out, []byte(time.Now().Format("Mon Jan 02 15:04:05 UTC 2006")+"\n")...)
	case "uname":
		return cwd, 0, append(out, e.uname(rest)...)
	case "ls":
		return cwd, 0, append(out, e.ls(cwd, rest)...)
	// ll/la/l 是 Ubuntu/Debian 默认 .bashrc 里带的别名（alias ll='ls -alF' 等），
	// 登录后极高频出现；本仿真 ls 不支持 -F（类型后缀），忽略即可，不影响可用性。
	case "ll":
		return cwd, 0, append(out, e.ls(cwd, append([]string{"-la"}, rest...))...)
	case "la":
		return cwd, 0, append(out, e.ls(cwd, append([]string{"-A"}, rest...))...)
	case "l":
		return cwd, 0, append(out, e.ls(cwd, rest)...)
	case "cat":
		if len(rest) == 0 {
			return cwd, 1, append(out, []byte("Usage: cat [OPTION]... [FILE]...\n")...)
		}
		for _, f := range rest {
			path := f
			if !strings.HasPrefix(path, "/") {
				path = joinPath(cwd, f)
			}
			content, err := e.fs.ReadFile(path)
			if err != nil {
				out = append(out, []byte("cat: "+f+": No such file or directory\n")...)
				continue
			}
			out = append(out, content...)
		}
		return cwd, 0, out
	case "ps":
		return cwd, 0, append(out, e.ps(ctx, rest)...)
	case "who":
		return cwd, 0, append(out, whoLine(ctx.user)...)
	case "top":
		return cwd, 0, append(out, e.topCmd()...)
	case "clear":
		return cwd, 0, append(out, []byte("\x1b[H\x1b[2J")...)
	case "history":
		for _, a := range rest {
			if a == "-c" {
				// 清空展示给攻击者的历史缓冲；不影响审计侧记录——每条命令在
				// Execute 完成时已经通过事件总线发布为 command.executed 事件，
				// 独立于这里的展示缓冲，攻击者"清痕迹"的尝试本身也完整落库。
				e.ClearHistory(ctx.sessionID)
				return cwd, 0, out
			}
		}
		hist := e.History(ctx.sessionID)
		var hb strings.Builder
		for i, c := range hist {
			fmt.Fprintf(&hb, "%5d  %s\n", i+1, c)
		}
		return cwd, 0, append(out, []byte(hb.String())...)
	case "true":
		return cwd, 0, out
	case "false":
		return cwd, 1, out
	case "exit", "logout":
		return cwd, 0, out
	case "grep", "egrep", "fgrep", "head", "tail", "wc", "sort", "uniq", "awk", "sed", "cut", "tr", "base64", "strings", "tee", "xargs", "sha256sum", "md5sum":
		return cwd, 0, append(out, e.filterCmd(ctx, cwd, bin, rest)...)
	case "env":
		return cwd, 0, append(out, e.envCmd(ctx, cwd)...)
	case "export":
		return cwd, 0, append(out, e.exportCmd(ctx, rest)...)
	case "unset":
		return cwd, 0, append(out, e.unsetCmd(ctx, rest)...)
	case "alias":
		return cwd, 0, append(out, e.aliasCmd(ctx, rest)...)
	case "unalias":
		return cwd, 0, append(out, e.unaliasCmd(ctx, rest)...)
	case "read":
		code, o := e.readCmd(ctx, rest)
		return cwd, code, append(out, o...)
	case "type":
		return cwd, 0, append(out, e.typeCmd(ctx, rest)...)
	case "command":
		return cwd, 0, append(out, e.commandCmd(ctx, rest)...)
	case "set":
		return cwd, 0, append(out, e.envCmd(ctx, cwd)...)
	case "which":
		return cwd, 0, append(out, e.whichCmd(rest)...)
	case "uptime":
		return cwd, 0, append(out, e.uptimeCmd(rest)...)
	case "free":
		return cwd, 0, append(out, []byte(freeText)...)
	case "df":
		return cwd, 0, append(out, []byte(dfText)...)
	case "mount":
		return cwd, 0, append(out, []byte(mountText)...)
	case "lscpu":
		return cwd, 0, append(out, lscpuCmd()...)
	case "nproc":
		return cwd, 0, append(out, nprocCmd()...)
	case "lsblk":
		return cwd, 0, append(out, lsblkCmd()...)
	case "getent":
		return cwd, 0, append(out, e.getentCmd(cwd, rest)...)
	case "basename":
		return cwd, 0, append(out, basenameCmd(rest)...)
	case "dirname":
		return cwd, 0, append(out, dirnameCmd(rest)...)
	case "readlink":
		return cwd, 0, append(out, e.readlinkCmd(cwd, rest)...)
	case "realpath":
		return cwd, 0, append(out, e.realpathCmd(cwd, rest)...)
	case "seq":
		return cwd, 0, append(out, seqCmd(rest)...)
	case "nl":
		return cwd, 0, append(out, e.nlCmd(cwd, rest)...)
	case "diff":
		return cwd, 0, append(out, e.diffCmd(cwd, rest)...)
	case "paste":
		return cwd, 0, append(out, e.pasteCmd(cwd, rest)...)
	case "join":
		return cwd, 0, append(out, e.joinCmd(cwd, rest)...)
	case "comm":
		return cwd, 0, append(out, e.commCmd(cwd, rest)...)
	case "expr":
		return cwd, 0, append(out, exprCmd(rest)...)
	case "bc":
		return cwd, 0, append(out, bcCmd(rest)...)
	case "dd":
		return cwd, 0, append(out, e.ddCmd(cwd, rest)...)
	case "groupadd":
		return cwd, 0, append(out, e.groupaddCmd(rest)...)
	case "groupdel":
		return cwd, 0, append(out, e.groupdelCmd(rest)...)
	case "groupmod":
		return cwd, 0, append(out, e.groupmodCmd(rest)...)
	case "reboot", "halt", "poweroff", "shutdown":
		return cwd, 0, append(out, powerCmd(bin, rest)...)
	case "ssh-keygen":
		return cwd, 0, append(out, e.sshKeygenCmd(cwd, rest)...)
	case "sleep":
		return cwd, 0, append(out, sleepCmd(rest)...)
	case "zip":
		return cwd, 0, append(out, e.zipCmd(cwd, rest)...)
	case "unzip":
		return cwd, 0, append(out, e.unzipCmd(cwd, rest)...)
	case "bzip2", "bunzip2":
		return cwd, 0, append(out, e.bzip2Cmd(cwd, rest)...)
	case "xz", "unxz":
		return cwd, 0, append(out, e.xzCmd(cwd, rest)...)
	case "nohup":
		code, o := e.nohupCmd(ctx, cwd, rest)
		return cwd, code, append(out, o...)
	case "timeout":
		code, o := e.timeoutCmd(ctx, cwd, rest)
		return cwd, code, append(out, o...)
	case "sudo":
		return cwd, 0, append(out, e.sudoCmd(ctx, cwd, rest)...)
	case "su":
		return cwd, 0, append(out, []byte("su: Authentication failure\n")...)
	case "find":
		return cwd, 0, append(out, e.findCmd(cwd, rest)...)
	case "netstat":
		return cwd, 0, append(out, netstatCmd(rest)...)
	case "ss":
		return cwd, 0, append(out, []byte(ssText)...)
	case "arp":
		return cwd, 0, append(out, []byte(arpText)...)
	case "last":
		return cwd, 0, append(out, []byte(lastText)...)
	case "lastlog":
		return cwd, 0, append(out, []byte(lastlogText)...)
	case "w":
		return cwd, 0, append(out, wText(ctx.user)...)
	case "ln":
		return cwd, 0, append(out, e.lnCmd(ctx, cwd, rest)...)
	case "jobs":
		return cwd, 0, append(out, e.jobsCmd(ctx)...)
	case "kill":
		return cwd, 0, append(out, e.killCmd(ctx, rest)...)
	case "pkill", "killall":
		code, o := e.pkillCmd(ctx, rest)
		return cwd, code, append(out, o...)
	case "vi", "vim", "nano":
		return cwd, 0, append(out, e.editorCmd(cwd, rest)...)
	case "screen", "tmux":
		return cwd, 0, append(out, tmuxCmd(bin, rest)...)
	case "chattr":
		o, c := e.chattrCmd(ctx, cwd, rest)
		return cwd, c, append(out, o...)
	case "lsattr":
		o, c := e.lsattrCmd(cwd, rest)
		return cwd, c, append(out, o...)
	case "crontab":
		return cwd, 0, append(out, e.crontabCmd(ctx, cwd, rest)...)
	case "useradd", "adduser":
		return cwd, 0, append(out, e.userAddCmd(bin, rest)...)
	case "userdel":
		return cwd, 0, append(out, e.userDelCmd(rest)...)
	case "usermod":
		return cwd, 0, append(out, e.usermodCmd(rest)...)
	case "passwd":
		return cwd, 0, append(out, e.passwdCmd(ctx, rest)...)
	case "systemctl", "service":
		return cwd, 0, append(out, e.systemctlCmd(bin, rest)...)
	case "iptables", "ip6tables":
		return cwd, 0, append(out, e.iptablesCmd(rest)...)
	case "ufw":
		return cwd, 0, append(out, e.ufwCmd(rest)...)
	case "touch":
		return cwd, 0, append(out, e.touchCmd(cwd, rest)...)
	case "mkdir", "rmdir":
		return cwd, 0, append(out, e.mkdirCmd(ctx, cwd, rest)...)
	case "rm":
		return cwd, 0, append(out, e.rmCmd(cwd, rest)...)
	case "mv":
		return cwd, 0, append(out, e.mvCmd(cwd, rest)...)
	case "cp":
		return cwd, 0, append(out, e.cpCmd(cwd, rest)...)
	case "chmod":
		return cwd, 0, append(out, e.chmodCmd(cwd, rest)...)
	case "chown":
		return cwd, 0, append(out, e.chownCmd(cwd, rest)...)
	case "file":
		return cwd, 0, append(out, e.fileCmd(cwd, rest)...)
	case "stat":
		return cwd, 0, append(out, e.statCmd(cwd, rest)...)
	case "du":
		return cwd, 0, append(out, e.duCmd(cwd, rest)...)
	case "tar":
		return cwd, 0, append(out, e.tarCmd(cwd, rest)...)
	case "gzip":
		return cwd, 0, append(out, e.gzipCmd(cwd, rest, false)...)
	case "gunzip":
		return cwd, 0, append(out, e.gzipCmd(cwd, rest, true)...)
	case "apt", "apt-get", "yum", "dnf":
		return cwd, 0, append(out, e.pkgCmd(bin, rest)...)
	case "make":
		return cwd, 0, append(out, e.makeCmd(cwd)...)
	case "git":
		return cwd, 0, append(out, e.gitCmd(ctx, cwd, rest)...)
	case "java":
		return cwd, 0, append(out, e.javaCmd(cwd, rest)...)
	case "rsync":
		return cwd, 0, append(out, e.rsyncCmd(cwd, rest)...)
	// 常用脚本解释器：sh/bash/python/perl 等。攻击者常用 -c/-e 内联代码执行
	// 反弹 shell 或下载载荷。蜜罐不真实执行，但需"假装成功"（exit 0，无输出），
	// 并将内联代码递归执行一次，使 wget/curl/重定向等副作用落入 VFS 与 vnet 检测。
	case "sh", "bash", "dash", "ash", "ksh", "zsh":
		nc, c, o := e.runInterpreter(ctx, cwd, bin, rest, out)
		return nc, c, o
	case "python", "python3", "python2", "perl", "php", "ruby", "lua", "node":
		nc, c, o := e.runInterpreter(ctx, cwd, bin, rest, out)
		return nc, c, o
	default:
		out = append(out, []byte("bash: "+args[0]+": command not found\n")...)
		return cwd, 127, out
	}
}

// runInterpreter 仿真解释器执行：提取 -c/-e 内联代码并递归执行一次，使 wget/curl/
// 重定向/触摸文件等副作用落入 VFS 与 vnet 检测。内联代码的输出与退出码丢弃——
// 非 shell 语言（python/perl/ruby/node）的代码无法用 shell 解析，透传会把
// `print(1+1)` 误报成 command not found；静默成功是更安全的一致性选择。
// cwd 变更亦丢弃（解释器子进程不影响父 shell）。嵌套超限时返回错误提示防递归 DoS。
func (e *Executor) runInterpreter(ctx *execCtx, cwd, bin string, args []string, out []byte) (string, int, []byte) {
	code := interpreterCode(args)
	if code == "" {
		return cwd, 0, out
	}
	if ctx.depth >= maxCmdSubstDepth {
		return cwd, 1, append(out, []byte(bin+": too many nested interpreter levels\n")...)
	}
	_, _ = e.executeAs(ctx.sessionID, cwd, code, ctx.depth+1, ctx.user)
	return cwd, 0, out
}

// interpreterCode 提取解释器内联代码：
//
//	-c <code>（sh/bash/python）、-e/-E <code>（perl/ruby）及 -cxxx 连写形式。
//
// 首个非选项参数（脚本文件路径）或无可提取代码时返回 ""，调用方静默成功。
func interpreterCode(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" || a == "-e" || a == "-E":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(a, "-c") && len(a) > 2:
			return a[2:]
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			return a[2:]
		case strings.HasPrefix(a, "-"):
			continue
		default:
			// 首个非选项参数是脚本文件路径：无内联代码
			return ""
		}
	}
	return ""
}

func (e *Executor) uname(args []string) []byte {
	all := false
	flags := map[byte]bool{}
	for _, a := range args {
		if a == "-a" {
			all = true
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, c := range a[1:] {
				flags[byte(c)] = true
			}
		}
	}
	parts := []string{"Linux", e.hostname, "5.15.0-91-generic", "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "x86_64", "x86_64", "x86_64", "GNU/Linux"}
	if all {
		return []byte(strings.Join(parts, " ") + "\n")
	}
	var out []string
	if flags['n'] {
		out = append(out, e.hostname)
	}
	if flags['r'] {
		out = append(out, "5.15.0-91-generic")
	}
	if flags['m'] {
		out = append(out, "x86_64")
	}
	if flags['s'] || len(flags) == 0 {
		out = append(out, "Linux")
	}
	if len(out) == 0 {
		return []byte("\n")
	}
	return []byte(strings.Join(out, " ") + "\n")
}

func (e *Executor) ls(cwd string, args []string) []byte {
	var paths []string
	showAll := false
	long := false
	color := false
	for _, a := range args {
		switch {
		case a == "-a" || a == "-la" || a == "-al":
			showAll, long = true, true
		case a == "-l":
			long = true
		case a == "-A":
			showAll = true
		case a == "--color" || a == "--color=always" || a == "--color=auto":
			color = true
		case a == "--color=never":
			color = false
		case strings.HasPrefix(a, "-"):
			// 忽略其他选项（-h -t -r 等），保持输出稳定
		default:
			paths = append(paths, a)
		}
	}
	if len(paths) == 0 {
		paths = []string{cwd}
	}
	var b strings.Builder
	for i, p := range paths {
		full := p
		if !strings.HasPrefix(full, "/") {
			full = joinPath(cwd, full)
		}
		infos, err := e.fs.List(full)
		if err != nil {
			// 参数可能是文件/符号链接本身（ls /etc/passwd、ls -l /tmp/link）
			if fi, ok := e.fs.Lstat(full); ok {
				if len(paths) > 1 {
					fmt.Fprintf(&b, "%s:\n", p)
				}
				b.WriteString(formatLsEntryNamed(fi, lsColorName(fi, fi.Name, color)) + "\n")
				continue
			}
			fmt.Fprintf(&b, "ls: cannot access '%s': No such file or directory\n", p)
			continue
		}
		if len(paths) > 1 {
			fmt.Fprintf(&b, "%s:\n", p)
		}
		if !long {
			var names []string
			if showAll {
				// 空目录下 "." ".." 仍按目录渲染：用零值 FileInfo（IsDir=false），
				// 颜色前缀由 display 决定，避免 infos[0] 越界
				var dotFI vfs.FileInfo
				if len(infos) > 0 {
					dotFI = infos[0]
				}
				names = append(names, lsColorName(dotFI, ".", color))
				names = append(names, lsColorName(dotFI, "..", color))
			}
			for _, f := range infos {
				if strings.HasPrefix(f.Name, ".") && !showAll {
					continue
				}
				names = append(names, lsColorName(f, f.Name, color))
			}
			b.WriteString(strings.Join(names, "  ") + "\n")
		} else {
			if showAll {
				if dot, ok := e.fs.Resolve(full); ok {
					b.WriteString(formatLsEntryNamed(dot, lsColorName(dot, ".", color)) + "\n")
				}
				if dd, ok := e.fs.Resolve(path.Join(full, "..")); ok {
					b.WriteString(formatLsEntryNamed(dd, lsColorName(dd, "..", color)) + "\n")
				}
			}
			for _, f := range infos {
				if strings.HasPrefix(f.Name, ".") && !showAll {
					continue
				}
				b.WriteString(formatLsEntryNamed(f, lsColorName(f, f.Name, color)) + "\n")
			}
		}
		if i < len(paths)-1 {
			b.WriteString("\n")
		}
	}
	return []byte(b.String())
}

// lsColorName 按 ls --color 规范给名称着色（仅显示名，不改变文件本身）：
// 目录粗体蓝、符号链接粗体青、可执行粗体绿、隐藏文件暗灰。
func lsColorName(f vfs.FileInfo, display string, color bool) string {
	if !color {
		return display
	}
	prefix := ""
	switch {
	case f.IsDir:
		prefix = "\x1b[01;34m"
	case strings.HasPrefix(f.Perm, "l"):
		prefix = "\x1b[01;36m"
	case strings.Contains(f.Perm, "x"):
		prefix = "\x1b[01;32m"
	case strings.HasPrefix(display, "."):
		prefix = "\x1b[01;30m"
	}
	if prefix == "" {
		return display
	}
	return prefix + display + "\x1b[0m"
}

// formatLsEntry 渲染单个 ls -l 条目：权限/属主/大小/修改时间（当年不显年份，往年显示年份）
func formatLsEntry(f vfs.FileInfo, long bool) string {
	return formatLsEntryNamed(f, f.Name)
}

// formatLsEntryNamed 用指定名称渲染条目（用于 "." 与 ".."）
func formatLsEntryNamed(f vfs.FileInfo, name string) string {
	size := f.Size
	if f.IsDir {
		size = 4096
	}
	mtime := f.Mtime
	if mtime.IsZero() {
		mtime = time.Now()
	}
	var ts string
	if mtime.Year() == time.Now().Year() {
		ts = mtime.Format("Jan 02 15:04")
	} else {
		ts = mtime.Format("Jan 02  2006")
	}
	entry := fmt.Sprintf("%s %s %s %8d %s %s", f.Perm, f.Owner, f.Group, size, ts, name)
	if f.Link != "" {
		entry += " -> " + f.Link
	}
	return entry
}

// printf 仿真 bash 内建 printf：逐个消耗参数填充格式串，格式用完时循环复用格式，
// 参数不足时按该转换的零值输出（字符串空、数字 0）。支持 %s/%d/%i/%x/%X/%o/%f/%c/%b%%、
// 宽度与精度（%5s/%.2f/%05d）以及 \n \t \r \\ \xHH 转义。
func (e *Executor) printf(args []string) []byte {
	if len(args) == 0 {
		return nil
	}
	format := unescapePrintf(args[0])
	vals := args[1:]
	var b strings.Builder
	vi := 0
	for i := 0; i < len(format); {
		if format[i] != '%' {
			b.WriteByte(format[i])
			i++
			continue
		}
		if i+1 < len(format) && format[i+1] == '%' {
			b.WriteByte('%')
			i += 2
			continue
		}
		// 解析 %[flags][width][.precision]verb
		j := i + 1
		flags := ""
		for j < len(format) && strings.ContainsRune("+- #0", rune(format[j])) {
			flags += string(format[j])
			j++
		}
		width := 0
		for j < len(format) && format[j] >= '0' && format[j] <= '9' {
			width = width*10 + int(format[j]-'0')
			j++
		}
		prec := -1
		if j < len(format) && format[j] == '.' {
			j++
			prec = 0
			for j < len(format) && format[j] >= '0' && format[j] <= '9' {
				prec = prec*10 + int(format[j]-'0')
				j++
			}
		}
		if j >= len(format) {
			b.WriteByte('%')
			break
		}
		verb := format[j]
		j++
		arg := ""
		if vi < len(vals) {
			arg = vals[vi]
			vi++
		}
		b.WriteString(formatPrintfVerb(verb, arg, flags, width, prec))
		i = j
	}
	return []byte(b.String())
}

// unescapePrintf 解释 printf 格式串里的转义序列
func unescapePrintf(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\\':
			b.WriteByte('\\')
		case '0':
			b.WriteByte(0)
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
				}
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// formatPrintfVerb 按单个转换符格式化一个参数
func formatPrintfVerb(verb byte, arg, flags string, width, prec int) string {
	var s string
	switch verb {
	case 's':
		s = arg
		if prec >= 0 && len(s) > prec {
			s = s[:prec]
		}
	case 'b':
		s = unescapePrintf(arg)
	case 'c':
		if arg != "" {
			s = arg[:1]
		}
	case 'd', 'i':
		n, _ := strconv.ParseInt(arg, 0, 64)
		s = strconv.FormatInt(n, 10)
	case 'x':
		n, _ := strconv.ParseInt(arg, 0, 64)
		s = strconv.FormatInt(n, 16)
	case 'X':
		n, _ := strconv.ParseInt(arg, 0, 64)
		s = strings.ToUpper(strconv.FormatInt(n, 16))
	case 'o':
		n, _ := strconv.ParseInt(arg, 0, 64)
		s = strconv.FormatInt(n, 8)
	case 'u':
		n, _ := strconv.ParseUint(arg, 0, 64)
		s = strconv.FormatUint(n, 10)
	case 'f', 'F', 'e', 'E', 'g':
		f, _ := strconv.ParseFloat(arg, 64)
		p := 6
		if prec >= 0 {
			p = prec
		}
		s = strconv.FormatFloat(f, verb, p, 64)
	default:
		return "%" + string(verb)
	}
	// 数字零填充（%05d），字符串/其他保持空格对齐
	if width > len(s) {
		pad := width - len(s)
		if strings.Contains(flags, "0") && strings.ContainsRune("diouxXfFeEg", rune(verb)) {
			if strings.HasPrefix(s, "-") {
				return "-" + strings.Repeat("0", pad) + s[1:]
			}
			return strings.Repeat("0", pad) + s
		}
		if strings.Contains(flags, "-") {
			return s + strings.Repeat(" ", pad)
		}
		return strings.Repeat(" ", pad) + s
	}
	return s
}

// --- P1 高频侦察命令 ---

// envCmd 输出标准环境（与 expandConfig 保持一致）+ 会话 export 的变量。
// 同名时会话变量覆盖内置值（与真实 shell 的 export 行为一致）。
func (e *Executor) envCmd(ctx *execCtx, cwd string) []byte {
	u := ctx.user
	base := map[string]string{
		"HOME": u.Home, "HOSTNAME": e.hostname, "LANG": "en_US.UTF-8", "LOGNAME": u.Name,
		"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"PWD":  cwd, "SHELL": "/bin/bash", "TERM": "xterm-256color", "USER": u.Name,
	}
	for k, v := range e.allVars(ctx.sessionID) {
		base[k] = v
	}
	keys := make([]string, 0, len(base))
	for k := range base {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, base[k])
	}
	return []byte(b.String())
}

// knownPaths 常见命令 → 可执行路径（仿真 which）
var knownPaths = map[string]string{
	"bash": "/usr/bin/bash", "sh": "/bin/sh", "ls": "/usr/bin/ls", "cat": "/usr/bin/cat",
	"cd": "shell builtin", "pwd": "shell builtin", "echo": "shell builtin", "grep": "/usr/bin/grep",
	"find": "/usr/bin/find", "ps": "/usr/bin/ps", "netstat": "/usr/bin/netstat", "ss": "/usr/sbin/ss",
	"curl": "/usr/bin/curl", "wget": "/usr/bin/wget", "nc": "/usr/bin/nc", "ncat": "/usr/bin/ncat",
	"python3": "/usr/bin/python3", "python": "/usr/bin/python", "perl": "/usr/bin/perl",
	"nano": "/usr/bin/nano", "vim": "/usr/bin/vim", "vi": "/usr/bin/vi", "tmux": "/usr/bin/tmux",
	"screen": "/usr/bin/screen", "chmod": "/usr/bin/chmod", "chown": "/usr/bin/chown",
	"base64": "/usr/bin/base64", "tar": "/usr/bin/tar", "apt": "/usr/bin/apt",
	"apt-get": "/usr/bin/apt-get", "yum": "/usr/bin/yum", "dnf": "/usr/bin/dnf",
	"gzip": "/bin/gzip", "gunzip": "/bin/gunzip", "make": "/usr/bin/make",
	"git": "/usr/bin/git", "java": "/usr/bin/java", "rsync": "/usr/bin/rsync",
	"top": "/usr/bin/top", "chattr": "/usr/bin/chattr", "lsattr": "/usr/bin/lsattr", "uptime": "/usr/bin/uptime",
	"crontab": "/usr/bin/crontab", "useradd": "/usr/sbin/useradd", "adduser": "/usr/sbin/adduser",
	"userdel": "/usr/sbin/userdel", "usermod": "/usr/sbin/usermod", "passwd": "/usr/bin/passwd",
	"systemctl": "/usr/bin/systemctl", "service": "/usr/sbin/service",
	"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables", "ufw": "/usr/sbin/ufw",
	"pkill": "/usr/bin/pkill", "killall": "/usr/bin/killall",
	"unset": "shell builtin", "alias": "shell builtin", "unalias": "shell builtin",
	"read": "shell builtin", "type": "shell builtin", "command": "shell builtin",
	"ln": "/bin/ln", "seq": "/usr/bin/seq", "nl": "/usr/bin/nl", "diff": "/usr/bin/diff",
	"paste": "/usr/bin/paste", "join": "/usr/bin/join", "comm": "/usr/bin/comm",
	"expr": "/usr/bin/expr", "bc": "/usr/bin/bc", "dd": "/bin/dd",
	"basename": "/usr/bin/basename", "dirname": "/usr/bin/dirname",
	"readlink": "/usr/bin/readlink", "realpath": "/usr/bin/realpath",
	"lscpu": "/usr/bin/lscpu", "nproc": "/usr/bin/nproc", "lsblk": "/usr/bin/lsblk",
	"getent": "/usr/bin/getent", "groupadd": "/usr/sbin/groupadd",
	"groupdel": "/usr/sbin/groupdel", "groupmod": "/usr/sbin/groupmod",
	"reboot": "/sbin/reboot", "shutdown": "/sbin/shutdown", "halt": "/sbin/halt",
	"poweroff": "/sbin/poweroff", "ssh-keygen": "/usr/bin/ssh-keygen",
	"sleep": "/bin/sleep", "nohup": "/usr/bin/nohup", "timeout": "/usr/bin/timeout",
	"zip": "/usr/bin/zip", "unzip": "/usr/bin/unzip", "bzip2": "/bin/bzip2",
	"bunzip2": "/usr/bin/bunzip2", "xz": "/usr/bin/xz", "unxz": "/usr/bin/unxz",
}

// whichCmd 仿真 which：返回命令路径；未找到 exit 1（无输出）
func (e *Executor) whichCmd(args []string) []byte {
	var b strings.Builder
	found := false
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if p, ok := knownPaths[a]; ok {
			b.WriteString(p + "\n")
			found = true
		}
	}
	if !found {
		return nil
	}
	return []byte(b.String())
}

// freeText 仿真 free（16GB 内存主机）
const freeText = `              total        used        free      shared  buff/cache   available
Mem:        16345628     4567128    8674300      102400     3104200    10626456
Swap:        2097148           0    2097148
`

// dfText 仿真 df
const dfText = `Filesystem     1K-blocks     Used Available Use% Mounted on
/dev/sda1      104755200 25589148  73902628  26% /
tmpfs           8172812       176   8172636   1% /dev/shm
/dev/sda2      524032000 389034120 108070856  79% /var
`

// mountText 仿真 mount
const mountText = `/dev/sda1 on / type ext4 (rw,relatime,errors=remount-ro)
/dev/sda2 on /var type ext4 (rw,relatime)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev)
`

// sudoCmd 仿真 sudo：-l 列出当前用户的权限；其余参数以 root 身份递归执行（有限递归，无死循环风险）
func (e *Executor) sudoCmd(ctx *execCtx, cwd string, args []string) []byte {
	if len(args) == 0 {
		return []byte("usage: sudo [-D level] -h | -K | -k | -V\n")
	}
	if args[0] == "-l" || args[0] == "--list" {
		return []byte(fmt.Sprintf(`Matching Defaults entries for %s on %s:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

User %s may run the following commands on %s:
    (ALL : ALL) ALL
`, ctx.user.Name, e.hostname, ctx.user.Name, e.hostname))
	}
	if args[0] == "-i" || args[0] == "-s" || args[0] == "-u" {
		return nil
	}
	// sudo <cmd>：一次性剥离所有连续 sudo 前缀（sudo sudo ls -> ls），
	// 避免逐层递归；深度超过 maxCmdSubstDepth 直接拒绝，防 sudo sudo ... 无限嵌套 DoS。
	sub := stripLeadingSudo(strings.TrimSpace(strings.Join(args, " ")))
	if sub == "" {
		return nil
	}
	if ctx.depth >= maxCmdSubstDepth {
		return []byte("sudo: too many levels of nested sudo\n")
	}
	_, res := e.executeAs(ctx.sessionID, cwd, sub, ctx.depth+1, rootIdentity()) // sudo：以 root 执行
	return res.Output
}

// stripLeadingSudo 去掉命令串开头所有连续的 "sudo" 前缀（含空白）。
// "sudo sudo ls" -> "ls"；"sudo -l" -> "sudo -l"（保留 sudo 选项给递归处理）。
func stripLeadingSudo(s string) string {
	for {
		t := strings.TrimSpace(s)
		if t == "sudo" {
			return ""
		}
		// 必须是独立单词 "sudo " 开头（后随空白），避免误剥 "sudosomething"
		if !strings.HasPrefix(t, "sudo ") {
			return t
		}
		rest := strings.TrimSpace(t[len("sudo "):])
		if rest == "" {
			return ""
		}
		// 下一个 token 是 sudo 选项（-...）时停止剥离，交给递归执行处理
		if strings.HasPrefix(rest, "-") {
			return t
		}
		s = rest
	}
}

// findCmd 仿真 find：支持 -name（通配符）/ -type / -maxdepth
func (e *Executor) findCmd(cwd string, args []string) []byte {
	roots := []string{}
	namePattern := ""
	useType := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-name" && i+1 < len(args):
			i++
			namePattern = args[i]
		case a == "-type" && i+1 < len(args):
			i++
			useType = args[i]
		case a == "-maxdepth" && i+1 < len(args):
			i++ // 忽略深度限制（遍历上限由 VFS Walk 保证）
		case strings.HasPrefix(a, "-"):
			// 忽略其他选项
		default:
			roots = append(roots, a)
		}
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var b strings.Builder
	limit := 0
	for _, r := range roots {
		full := r
		if !strings.HasPrefix(full, "/") {
			full = joinPath(cwd, r)
		}
		userPrefix := r
		e.fs.Walk(full, func(rel string, fi vfs.FileInfo) bool {
			if limit >= 500 { // 结果上限防输出洪泛
				return false
			}
			if useType != "" {
				isDir := fi.IsDir
				if (useType == "f" && isDir) || (useType == "d" && !isDir) {
					return true
				}
			}
			if namePattern != "" && !globMatch(namePattern, fi.Name) {
				return true
			}
			limit++
			// 输出以用户输入路径为前缀的相对路径
			p := userPrefix + "/" + rel
			if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "./") {
				p = "./" + p
			}
			b.WriteString(p + "\n")
			return true
		})
	}
	return []byte(b.String())
}

// touchCmd 仿真 touch：创建空文件或更新 mtime
func (e *Executor) touchCmd(cwd string, args []string) []byte {
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		targets = append(targets, a)
	}
	var b strings.Builder
	for _, t := range targets {
		full := absPath(cwd, t)
		if err := e.fs.Touch(full); err != nil {
			if _, exists := e.fs.Resolve(full); exists && errors.Is(err, vfs.ErrNotPermitted) {
				fmt.Fprintf(&b, "touch: setting times of '%s': %s\n", t, err)
			} else {
				fmt.Fprintf(&b, "touch: cannot touch '%s': %s\n", t, err)
			}
		}
	}
	return []byte(b.String())
}

// mkdirCmd 仿真 mkdir/rmdir
func (e *Executor) mkdirCmd(ctx *execCtx, cwd string, args []string) []byte {
	parents := false
	var targets []string
	for _, a := range args {
		switch {
		case a == "-p":
			parents = true
		case strings.HasPrefix(a, "-"):
		default:
			targets = append(targets, a)
		}
	}
	var b strings.Builder
	for _, t := range targets {
		full := absPath(cwd, t)
		if !parents {
			if fi, ok := e.fs.Resolve(path.Dir(full)); !ok || !fi.IsDir {
				fmt.Fprintf(&b, "mkdir: cannot create directory '%s': No such file or directory\n", t)
				continue
			}
		}
		if err := e.fs.Mkdir(full, "drwxr-xr-x", ctx.user.Name, groupName(ctx.user)); err != nil {
			fmt.Fprintf(&b, "mkdir: cannot create directory '%s': %s\n", t, err)
		}
	}
	return []byte(b.String())
}

// rmCmd 仿真 rm/rm -r/rm -f
func (e *Executor) rmCmd(cwd string, args []string) []byte {
	recursive, force := false, false
	var targets []string
	for _, a := range args {
		switch {
		case a == "-r" || a == "-R" || a == "-rf" || a == "-fr":
			recursive = true
		case a == "-f":
			force = true
		case strings.HasPrefix(a, "-"):
		default:
			targets = append(targets, a)
		}
	}
	var b strings.Builder
	for _, t := range targets {
		full := absPath(cwd, t)
		var err error
		if recursive {
			err = e.fs.RemoveAll(full)
		} else {
			err = e.fs.Remove(full)
		}
		// -f 只忽略"文件不存在"；权限类错误（如 chattr +i 的 Operation not permitted）照常报
		if err != nil && (!force || errors.Is(err, vfs.ErrNotPermitted)) {
			fmt.Fprintf(&b, "rm: cannot remove '%s': %s\n", t, err)
		}
	}
	return []byte(b.String())
}

// mvCmd 仿真 mv：mv src... dst（dst 为目录时移入）
func (e *Executor) mvCmd(cwd string, args []string) []byte {
	if len(args) < 2 {
		return []byte("mv: missing destination file operand\n")
	}
	var srcs []string
	for _, a := range args[:len(args)-1] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		srcs = append(srcs, a)
	}
	dst := args[len(args)-1]
	dstFull := absPath(cwd, dst)
	var b strings.Builder
	for _, s := range srcs {
		srcFull := absPath(cwd, s)
		target := dstFull
		if e.fs.IsDir(dstFull) {
			target = path.Join(dstFull, path.Base(s))
		}
		if err := e.fs.Rename(srcFull, target); err != nil {
			fmt.Fprintf(&b, "mv: cannot move '%s' to '%s': %s\n", s, dst, err)
		}
	}
	return []byte(b.String())
}

// cpCmd 仿真 cp：cp [-r] src... dst
func (e *Executor) cpCmd(cwd string, args []string) []byte {
	recursive := false
	var rest []string
	for _, a := range args {
		switch {
		case a == "-r" || a == "-R" || a == "-rf":
			recursive = true
		case strings.HasPrefix(a, "-"):
		default:
			rest = append(rest, a)
		}
	}
	if len(rest) < 2 {
		return []byte("cp: missing destination file operand\n")
	}
	dst := rest[len(rest)-1]
	dstFull := absPath(cwd, dst)
	var b strings.Builder
	for _, s := range rest[:len(rest)-1] {
		srcFull := absPath(cwd, s)
		if fi, ok := e.fs.Resolve(srcFull); ok && fi.IsDir && !recursive {
			fmt.Fprintf(&b, "cp: -r not specified; omitting directory '%s'\n", s)
			continue
		}
		target := dstFull
		if e.fs.IsDir(dstFull) {
			target = path.Join(dstFull, path.Base(s))
		}
		if err := e.fs.Copy(srcFull, target); err != nil {
			if errors.Is(err, vfs.ErrNotPermitted) {
				fmt.Fprintf(&b, "cp: cannot create regular file '%s': %s\n", dst, err)
			} else {
				fmt.Fprintf(&b, "cp: cannot stat '%s': %s\n", s, err)
			}
		}
	}
	return []byte(b.String())
}

// chmodCmd 仿真 chmod：数字模式（644/755…）与简化符号模式（+x/-w）
func (e *Executor) chmodCmd(cwd string, args []string) []byte {
	if len(args) < 2 {
		return []byte("chmod: missing operand\n")
	}
	mode := args[0]
	symbolic := strings.ContainsAny(mode, "+-=")
	var b strings.Builder
	for _, t := range args[1:] {
		if strings.HasPrefix(t, "-") {
			continue
		}
		full := absPath(cwd, t)
		var perm string
		if symbolic {
			cur, ok := e.fs.Resolve(full)
			if !ok {
				fmt.Fprintf(&b, "chmod: cannot access '%s': No such file or directory\n", t)
				continue
			}
			newPerm, err := applySymbolicMode(cur.Perm, mode)
			if err != nil {
				fmt.Fprintf(&b, "chmod: invalid mode: '%s'\n", mode)
				continue
			}
			perm = newPerm
		} else {
			perm = octalToPerm(mode)
		}
		if perm == "" {
			fmt.Fprintf(&b, "chmod: invalid mode: '%s'\n", mode)
			continue
		}
		if err := e.fs.Chmod(full, perm); err != nil {
			if errors.Is(err, vfs.ErrNotPermitted) {
				fmt.Fprintf(&b, "chmod: changing permissions of '%s': %s\n", t, err)
			} else {
				fmt.Fprintf(&b, "chmod: cannot access '%s': %s\n", t, err)
			}
		}
	}
	return []byte(b.String())
}

// applySymbolicMode 把符号模式（如 u+x、go-w、a=r、+x）应用到当前权限串，
// 返回新的 10 字符权限串。支持 who=u/g/o/a 组合与 perm=r/w/x 组合，省略 who 视为 a。
func applySymbolicMode(cur, mode string) (string, error) {
	if len(cur) < 10 {
		return "", fmt.Errorf("invalid current mode")
	}
	// 当前 rwx 位 → 整数
	bits := [3]int{}
	groups := []string{cur[1:4], cur[4:7], cur[7:10]}
	for i, g := range groups {
		for j, c := range []byte{'r', 'w', 'x'} {
			if g[j] == c {
				bits[i] |= 1 << (2 - j)
			}
		}
	}
	// 逗号分隔的多段模式
	for _, seg := range strings.Split(mode, ",") {
		who, op, perms := "", byte(0), ""
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c == '+' || c == '-' || c == '=' {
				op = c
				who = seg[:i]
				perms = seg[i+1:]
				break
			}
		}
		if op == 0 {
			return "", fmt.Errorf("invalid mode")
		}
		targets := []int{0, 1, 2}
		if who != "" && who != "a" {
			targets = nil
			for _, w := range who {
				switch w {
				case 'u':
					targets = append(targets, 0)
				case 'g':
					targets = append(targets, 1)
				case 'o':
					targets = append(targets, 2)
				case 'a':
					targets = []int{0, 1, 2}
				}
			}
		}
		mask := 0
		for _, p := range perms {
			switch p {
			case 'r':
				mask |= 4
			case 'w':
				mask |= 2
			case 'x':
				mask |= 1
			}
		}
		for _, t := range targets {
			switch op {
			case '+':
				bits[t] |= mask
			case '-':
				bits[t] &^= mask
			case '=':
				bits[t] = mask
			}
		}
	}
	newPerm := string(cur[0])
	for _, v := range bits {
		newPerm += fmt.Sprintf("%c%c%c",
			boolToRune(v&4 != 0, 'r'), boolToRune(v&2 != 0, 'w'), boolToRune(v&1 != 0, 'x'))
	}
	return newPerm, nil
}

func boolToRune(ok bool, r rune) rune {
	if ok {
		return r
	}
	return '-'
}

// chownCmd 仿真 chown：chown user[:group] file...
func (e *Executor) chownCmd(cwd string, args []string) []byte {
	if len(args) < 2 {
		return []byte("chown: missing operand\n")
	}
	ug := strings.SplitN(args[0], ":", 2)
	owner, group := ug[0], ""
	if len(ug) > 1 {
		group = ug[1]
	}
	var b strings.Builder
	for _, t := range args[1:] {
		if strings.HasPrefix(t, "-") {
			continue
		}
		full := absPath(cwd, t)
		if err := e.fs.Chown(full, owner, group); err != nil {
			if errors.Is(err, vfs.ErrNotPermitted) {
				fmt.Fprintf(&b, "chown: changing ownership of '%s': %s\n", t, err)
			} else {
				fmt.Fprintf(&b, "chown: cannot access '%s': %s\n", t, err)
			}
		}
	}
	return []byte(b.String())
}

// fileCmd 仿真 file：按内容 magic 判断类型
func (e *Executor) fileCmd(cwd string, args []string) []byte {
	var b strings.Builder
	for _, f := range args {
		if strings.HasPrefix(f, "-") {
			continue
		}
		full := absPath(cwd, f)
		fi, ok := e.fs.Resolve(full)
		if !ok {
			fmt.Fprintf(&b, "%s: cannot open '%s' (No such file or directory)\n", f, f)
			continue
		}
		if fi.IsDir {
			fmt.Fprintf(&b, "%s: directory\n", f)
			continue
		}
		data, err := e.fs.ReadFile(full)
		if err != nil {
			fmt.Fprintf(&b, "%s: data\n", f)
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", f, detectFileType(full, data))
	}
	return []byte(b.String())
}

// detectFileType 按内容识别文件类型
func detectFileType(name string, data []byte) string {
	if len(data) >= 4 && data[0] == 0x7f && string(data[1:4]) == "ELF" {
		return "ELF 64-bit LSB executable, x86-64"
	}
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		return "gzip compressed data"
	}
	if len(data) >= 5 && string(data[:5]) == "%PDF-" {
		return "PDF document"
	}
	if strings.HasSuffix(name, ".py") {
		return "Python script, ASCII text executable"
	}
	if strings.HasSuffix(name, ".sh") {
		return "POSIX shell script, ASCII text executable"
	}
	// 是否为二进制（含 NUL）
	for _, c := range data {
		if c == 0 {
			return "data"
		}
	}
	return "ASCII text"
}

// statCmd 仿真 stat：输出文件元数据
func (e *Executor) statCmd(cwd string, args []string) []byte {
	var b strings.Builder
	for _, f := range args {
		if strings.HasPrefix(f, "-") {
			continue
		}
		full := absPath(cwd, f)
		fi, ok := e.fs.Resolve(full)
		if !ok {
			fmt.Fprintf(&b, "stat: cannot stat '%s': No such file or directory\n", f)
			continue
		}
		typ := "regular file"
		if fi.IsDir {
			typ = "directory"
		}
		fsize := fi.Size
		if fi.IsDir {
			fsize = 4096
		}
		ts := fi.Mtime
		if ts.IsZero() {
			ts = time.Now()
		}
		fmt.Fprintf(&b, "  File: %s\n  Size: %d\tBlocks: %d          IO Block: 4096   %s\n"+
			"Device: 800h/2048d\tInode: %d  Links: 1\nAccess: (%s)\tUid: (    0/    root)   Gid: (    0/    root)\n"+
			"Access: %s\nModify: %s\nChange: %s\n Birth: -\n",
			f, fsize, (fsize+1023)/1024*2, typ,
			fnv32(full)%100000+1, fi.Perm,
			ts.Format("2006-01-02 15:04:05.000000000 +0000"),
			ts.Format("2006-01-02 15:04:05.000000000 +0000"),
			ts.Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return []byte(b.String())
}

// duCmd 仿真 du -sh/-s：统计文件或目录总大小
func (e *Executor) duCmd(cwd string, args []string) []byte {
	human := false
	var targets []string
	for _, a := range args {
		switch {
		case a == "-h" || a == "-sh":
			human = true
		case a == "-s" || a == "-sh" || a == "-k":
		case strings.HasPrefix(a, "-"):
		default:
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	var b strings.Builder
	for _, t := range targets {
		full := absPath(cwd, t)
		var total int64
		if fi, ok := e.fs.Resolve(full); ok {
			if fi.IsDir {
				total = 4096
				e.fs.Walk(full, func(_ string, fi vfs.FileInfo) bool {
					if fi.IsDir {
						total += 4096
					} else {
						total += fi.Size
					}
					return true
				})
			} else {
				total = fi.Size
			}
		}
		kb := total / 1024
		if human {
			fmt.Fprintf(&b, "%.1fM\t%s\n", float64(total)/1024/1024, t)
		} else {
			fmt.Fprintf(&b, "%d\t%s\n", kb, t)
		}
	}
	return []byte(b.String())
}

// topCmd 仿真 top：本仿真 shell 没有真实的屏幕刷新循环，无论交互模式还是
// -bn1 批处理模式，都只输出一次静态快照（与 free/ps 的简化方式一致），
// 数值与 uptimeCmd/freeText 保持一致，避免同一台"机器"的负载/内存数字互相矛盾。
func (e *Executor) topCmd() []byte {
	now := time.Now()
	return []byte(fmt.Sprintf(`top - %s
Tasks:  92 total,   1 running,  91 sleeping,   0 stopped,   0 zombie
%%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.3 id,  0.1 wa,  0.0 hi,  0.1 si,  0.0 st
MiB Mem :  15962.5 total,   8471.0 free,   4460.9 used,   3030.7 buff/cache
MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.  10377.2 avail Mem

    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND
      1 root      20   0  167020  11976   8564 S   0.0   0.1   0:02.14 systemd
    378 root      20   0   14100   7168   6144 S   0.0   0.0   0:00.31 sshd
    402 root      20   0   14232   6720   5760 S   0.0   0.0   0:00.05 sshd
    403 root      20   0    9124   5340   4544 S   0.0   0.0   0:00.08 bash
    420 root      20   0    9328   5560   4544 R   0.3   0.0   0:00.01 top
`, uptimeHeader(now, vfs.Uptime())))
}

// stripArchiveExt 去掉常见归档/压缩扩展名，得到 tar 解包后"看起来应该在的"条目名
// （攻击者的载荷压缩包绝大多数是单文件/单目录，这个近似足够撑住后续 ls/chmod +x）。
func stripArchiveExt(name string) string {
	for _, ext := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz", ".tar", ".gz", ".bz2", ".xz"} {
		if strings.HasSuffix(name, ext) {
			trimmed := strings.TrimSuffix(name, ext)
			if trimmed != "" {
				return trimmed
			}
		}
	}
	return name
}

// tarCmd 仿真 tar：支持 -x/-c/-t 三种模式的短选项组合（-xzf/-czvf/-tf 等）与对应
// 长选项，以及 -C dir、-f/--file FILE。不做真实压缩/解包，只在 VFS 里维持
// "看起来一致"的状态：create 落地一个占位归档文件；extract 在目标目录下生成一个
// 以归档名（去掉压缩后缀）命名的条目，供后续 ls/chmod +x/./entry 继续走下去。
func (e *Executor) tarCmd(cwd string, args []string) []byte {
	var mode byte
	var file, changeDir string
	verbose := false
	var operands []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--file":
			if i+1 < len(args) {
				i++
				file = args[i]
			}
		case strings.HasPrefix(a, "--file="):
			file = strings.TrimPrefix(a, "--file=")
		case a == "-C" || a == "--directory":
			if i+1 < len(args) {
				i++
				changeDir = args[i]
			}
		case a == "--extract" || a == "--get":
			mode = 'x'
		case a == "--create":
			mode = 'c'
		case a == "--list":
			mode = 't'
		case a == "--verbose":
			verbose = true
		case strings.HasPrefix(a, "-") && a != "-":
			cluster := strings.TrimPrefix(a, "-")
			hasF := false
			for _, c := range cluster {
				switch c {
				case 'x':
					mode = 'x'
				case 'c':
					mode = 'c'
				case 't':
					mode = 't'
				case 'v':
					verbose = true
				case 'f':
					hasF = true
				}
			}
			if hasF && file == "" && i+1 < len(args) {
				i++
				file = args[i]
			}
		default:
			operands = append(operands, a)
		}
	}
	if file == "" && len(operands) > 0 {
		file = operands[0]
		operands = operands[1:]
	}
	if file == "" || mode == 0 {
		return []byte("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n" +
			"Try 'tar --help' or 'tar --usage' for more information.\n")
	}

	archivePath := absPath(cwd, file)
	destDir := cwd
	if changeDir != "" {
		destDir = absPath(cwd, changeDir)
	}

	switch mode {
	case 'c':
		var b strings.Builder
		if verbose {
			for _, op := range operands {
				fmt.Fprintf(&b, "%s\n", op)
			}
		}
		// gzip 魔数开头的占位内容：让后续 file(1) 之类的探测也不至于太离谱
		placeholder := append([]byte{0x1f, 0x8b, 0x08, 0x00}, []byte("tar-sim-placeholder")...)
		if err := e.fs.WriteFile(archivePath, placeholder); err != nil {
			fmt.Fprintf(&b, "tar: %s: %s\n", file, err)
		}
		return []byte(b.String())
	case 't', 'x':
		if _, ok := e.fs.Resolve(archivePath); !ok {
			return []byte(fmt.Sprintf("tar (child): %s: Cannot open: No such file or directory\ntar (child): Error is not recoverable: exiting now\n", file))
		}
		entry := stripArchiveExt(path.Base(file))
		if mode == 't' {
			return []byte(entry + "\n")
		}
		target := path.Join(destDir, entry)
		var b strings.Builder
		if verbose {
			fmt.Fprintf(&b, "%s\n", entry)
		}
		if err := e.fs.WriteFile(target, []byte{}); err != nil {
			fmt.Fprintf(&b, "tar: %s: %s\n", entry, err)
		}
		return []byte(b.String())
	default:
		return []byte("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n")
	}
}

// gzipCmd 仿真 gzip/gunzip：不做真实压缩算法，只在文件名后缀与存在性上保持
// 一致（压缩后原文件消失、多出 .gz；解压反向），支持 -k 保留原件、-d 走解压
// 语义、-c 输出到 stdout 不改动文件。
func (e *Executor) gzipCmd(cwd string, args []string, decompress bool) []byte {
	keep := false
	toStdout := false
	var targets []string
	for _, a := range args {
		switch {
		case a == "-k" || a == "--keep":
			keep = true
		case a == "-c" || a == "--stdout" || a == "--to-stdout":
			toStdout = true
		case a == "-d" || a == "--decompress" || a == "--uncompress":
			decompress = true
		case strings.HasPrefix(a, "-"):
			// 忽略压缩等级(-9)等其他选项
		default:
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return []byte("gzip: compressed data not written to a terminal. Use -f to force compression.\nFor help, type: gzip -h\n")
	}
	var b strings.Builder
	for _, t := range targets {
		src := absPath(cwd, t)
		content, err := e.fs.ReadFile(src)
		if err != nil {
			fmt.Fprintf(&b, "gzip: %s: No such file or directory\n", t)
			continue
		}
		var dstName string
		if decompress {
			dstName = strings.TrimSuffix(t, ".gz")
			if dstName == t {
				fmt.Fprintf(&b, "gzip: %s: unknown suffix -- ignored\n", t)
				continue
			}
		} else {
			dstName = t + ".gz"
		}
		var result []byte
		if decompress {
			zr, err := gzip.NewReader(bytes.NewReader(content))
			if err != nil {
				fmt.Fprintf(&b, "gzip: %s: not in gzip format\n", t)
				continue
			}
			result, err = io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				fmt.Fprintf(&b, "gzip: %s: unexpected end of file\n", t)
				continue
			}
		} else {
			var zbuf bytes.Buffer
			zw := gzip.NewWriter(&zbuf)
			if _, err := zw.Write(content); err != nil {
				fmt.Fprintf(&b, "gzip: %s\n", err)
				continue
			}
			if err := zw.Close(); err != nil {
				fmt.Fprintf(&b, "gzip: %s\n", err)
				continue
			}
			result = zbuf.Bytes()
		}
		if toStdout {
			b.Write(result)
			continue
		}
		dst := absPath(cwd, dstName)
		if err := e.fs.WriteFile(dst, result); err != nil {
			fmt.Fprintf(&b, "gzip: %s\n", err)
			continue
		}
		if !keep {
			_ = e.fs.Remove(src)
		}
	}
	return []byte(b.String())
}

// pkgCmd 仿真 apt/apt-get/yum/dnf：不真实安装任何东西，只吐出与真实包管理器
// 相似的多行日志，让"装 masscan/nmap/screen 等工具"或探测网络出口这类攻击者
// 常见的收尾动作走完整流程而不是 command not found。
func (e *Executor) pkgCmd(mgr string, args []string) []byte {
	var pkgs []string
	sub := ""
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if sub == "" {
			sub = a
			continue
		}
		pkgs = append(pkgs, a)
	}
	aptLike := mgr == "apt" || mgr == "apt-get"
	switch sub {
	case "update", "check-update", "makecache":
		if aptLike {
			return []byte("Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n" +
				"Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n" +
				"All packages are up to date.\n")
		}
		return []byte("Loaded plugins: fastestmirror\nLoading mirror speeds from cached hostfile\nNo packages marked for update\n")
	case "install":
		if len(pkgs) == 0 {
			return []byte(mgr + ": missing package name(s)\n")
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"+
			"The following NEW packages will be installed:\n  %s\n0 upgraded, %d newly installed, 0 to remove and 0 not upgraded.\n",
			strings.Join(pkgs, " "), len(pkgs))
		for _, p := range pkgs {
			fmt.Fprintf(&b, "Setting up %s ...\n", p)
		}
		return []byte(b.String())
	case "remove", "purge", "erase":
		if len(pkgs) == 0 {
			return []byte(mgr + ": missing package name(s)\n")
		}
		return []byte(fmt.Sprintf("Reading package lists... Done\nThe following packages will be REMOVED:\n  %s\n"+
			"0 upgraded, 0 newly installed, %d to remove and 0 not upgraded.\n", strings.Join(pkgs, " "), len(pkgs)))
	case "upgrade", "dist-upgrade":
		return []byte("Reading package lists... Done\nBuilding dependency tree... Done\nCalculating upgrade... Done\n" +
			"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	case "list":
		return []byte("Listing... Done\n")
	case "search":
		if len(pkgs) == 0 {
			return nil
		}
		return []byte(fmt.Sprintf("Sorting... Done\nFull Text Search... Done\nno packages found matching %s\n", pkgs[0]))
	case "":
		return []byte(fmt.Sprintf("%s 2.7.14 (amd64)\nUsage: %s [options] command\n", mgr, mgr))
	default:
		return []byte(fmt.Sprintf("E: Invalid operation %s\n", sub))
	}
}

// makeCmd 仿真 make：本仿真文件系统里几乎不会有真实 Makefile，绝大多数情况下
// 和真实 GNU make 一样直接报"没有目标也没有 makefile"。
func (e *Executor) makeCmd(cwd string) []byte {
	for _, name := range []string{"Makefile", "makefile", "GNUmakefile"} {
		if _, err := e.fs.ReadFile(absPath(cwd, name)); err == nil {
			return []byte("make: Nothing to be done for 'all'.\n")
		}
	}
	return []byte("make: *** No targets specified and no makefile found.  Stop.\n")
}

// gitCmd 仿真常见 git 子命令：clone 会在 VFS 里真正建出目录，让后续 ls/cd 能
// 继续走下去；status/log/pull 等在"当前目录不是仓库"这个（对我们的仿真环境
// 而言几乎总是成立的）默认场景下给出与真实 git 一致的报错。
func (e *Executor) gitCmd(ctx *execCtx, cwd string, args []string) []byte {
	if len(args) == 0 {
		return []byte("usage: git [--version] [--help] <command> [<args>]\n")
	}
	sub, rest := args[0], args[1:]
	const notARepo = "fatal: not a git repository (or any of the parent directories): .git\n"
	switch sub {
	case "--version":
		return []byte("git version 2.43.0\n")
	case "clone":
		var url string
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				url = a
				break
			}
		}
		if url == "" {
			return []byte("usage: git clone [<options>] [--] <repo> [<dir>]\n")
		}
		name := strings.TrimSuffix(path.Base(url), ".git")
		if name == "" {
			name = "repo"
		}
		dst := path.Join(cwd, name)
		var b strings.Builder
		fmt.Fprintf(&b, "Cloning into '%s'...\n", name)
		if err := e.fs.Mkdir(dst, "drwxr-xr-x", ctx.user.Name, groupName(ctx.user)); err != nil {
			fmt.Fprintf(&b, "fatal: destination path '%s' already exists and is not an empty directory.\n", name)
			return []byte(b.String())
		}
		fmt.Fprintf(&b, "remote: Enumerating objects: 42, done.\n"+
			"remote: Counting objects: 100%% (42/42), done.\n"+
			"remote: Compressing objects: 100%% (30/30), done.\n"+
			"Receiving objects: 100%% (42/42), 18.20 KiB | 2.60 MiB/s, done.\n"+
			"Resolving deltas: 100%% (12/12), done.\n")
		return []byte(b.String())
	case "status", "log", "pull", "fetch", "push", "diff", "branch", "add", "commit":
		return []byte(notARepo)
	case "init":
		return []byte(fmt.Sprintf("Initialized empty Git repository in %s/.git/\n", cwd))
	default:
		return []byte(fmt.Sprintf("git: '%s' is not a git command. See 'git --help'.\n", sub))
	}
}

// javaCmd 仿真 java：覆盖 -version 与 -jar 两种攻击者最常见的用法
// （前者是环境探测，后者是运行下载下来的 jar 载荷）。
func (e *Executor) javaCmd(cwd string, args []string) []byte {
	if len(args) == 0 {
		return []byte("Usage: java [options] <mainclass> [args...]\n" +
			"           (to execute a class)\n" +
			"   or  java [options] -jar <jarfile> [args...]\n" +
			"           (to execute a jar file)\n")
	}
	for i, a := range args {
		if a == "-version" || a == "--version" {
			return []byte("openjdk version \"17.0.9\" 2023-10-17\n" +
				"OpenJDK Runtime Environment (build 17.0.9+9-Ubuntu-122.04)\n" +
				"OpenJDK 64-Bit Server VM (build 17.0.9+9-Ubuntu-122.04, mixed mode, sharing)\n")
		}
		if a == "-jar" && i+1 < len(args) {
			jar := args[i+1]
			if _, err := e.fs.ReadFile(absPath(cwd, jar)); err != nil {
				return []byte(fmt.Sprintf("Error: Unable to access jarfile %s\n", jar))
			}
			return []byte(fmt.Sprintf("Error: Invalid or corrupt jarfile %s\n", jar))
		}
	}
	return []byte(fmt.Sprintf("Error: Could not find or load main class %s\n", args[0]))
}

// rsyncCmd 仿真 rsync：本地路径之间做一次真实拷贝以保持 VFS 状态一致；
// 远程形式（user@host:path）只吐出常见的传输摘要文本，不落地任何数据
// （rsync 尚未接入 vnet 的外联检测，这是已知的后续待办，见 README/架构文档）。
func (e *Executor) rsyncCmd(cwd string, args []string) []byte {
	var rest []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			rest = append(rest, a)
		}
	}
	if len(rest) < 2 {
		return []byte("rsync: missing source/destination\nrsync error: syntax or usage error (code 1)\n")
	}
	dst := rest[len(rest)-1]
	srcs := rest[:len(rest)-1]
	isRemote := func(p string) bool { return strings.Contains(p, ":") && !strings.HasPrefix(p, "/") }

	var b strings.Builder
	b.WriteString("sending incremental file list\n")
	var total int64
	for _, s := range srcs {
		if isRemote(s) || isRemote(dst) {
			fmt.Fprintf(&b, "%s\n", path.Base(strings.TrimPrefix(s, "/")))
			continue
		}
		srcFull := absPath(cwd, s)
		dstFull := absPath(cwd, dst)
		target := dstFull
		if e.fs.IsDir(dstFull) {
			target = path.Join(dstFull, path.Base(s))
		}
		if content, err := e.fs.ReadFile(srcFull); err == nil {
			_ = e.fs.WriteFile(target, content)
			total += int64(len(content))
			fmt.Fprintf(&b, "%s\n", path.Base(s))
		} else if e.fs.IsDir(srcFull) {
			fmt.Fprintf(&b, "%s/\n", path.Base(s))
		} else {
			fmt.Fprintf(&b, "rsync: change_dir \"%s\" failed: No such file or directory (2)\n", s)
		}
	}
	fmt.Fprintf(&b, "\nsent %d bytes  received 96 bytes  %.2f bytes/sec\ntotal size is %d  speedup is 1.00\n",
		total+128, float64(total+224), total)
	return []byte(b.String())
}

// netstatCmd 动态生成 netstat 输出：LISTEN 行与 ps 进程表联动（sshd 378/nginx 815/mysqld 920），
// 非 -l 模式追加若干动态 ESTABLISHED 连接（本机 IP 与 ifconfig 一致），提升仿真真实度。
// ---- crontab / 用户与账号管理 / systemctl / 防火墙 ----

// crontabCmd 仿真 crontab：以 VFS 里 /var/spool/cron/crontabs/<user>（已在
// bootstrap 阶段预置了一份看似真实的 root crontab）为唯一状态源，覆盖 -l
// （查看）/-r（删除）/crontab FILE（从文件安装）三种最常见、且不需要真实
// 交互式编辑器的用法。-e 需要打开 $EDITOR 交互编辑，本仿真 shell 没有真实的
// 全屏模态编辑器（同 vi/nano，见 execOne 里的说明），按同样方式静默成功处理。
//
// 已知限制：真实攻击脚本常见的 `(crontab -l; echo job) | crontab -` 管道安装
// 方式暂不支持——管道链目前只把上游输出转交给固定的过滤命令集合（grep/sed/awk
// 等，见 parse.go 的 isFilter），crontab 不在其中，`crontab -` 读不到管道里的
// 内容。要支持需要把 isFilter 的范围扩大成"愿意消费 stdin 的命令"这个更通用的
// 概念，这个改动会影响 curl|bash 这类更常见的场景，值得单独一次改动处理。
func (e *Executor) crontabCmd(ctx *execCtx, cwd string, args []string) []byte {
	user := ctx.user.Name // 登录名已经过 SanitizeUsername，可安全拼进路径
	crontabPath := "/var/spool/cron/crontabs/" + user

	list, remove := false, false
	var file string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-l" || a == "--list":
			list = true
		case a == "-r" || a == "--remove":
			remove = true
		case a == "-e" || a == "--edit":
			return nil // 无真实交互编辑器，静默成功（同 vi/nano）
		case a == "-u" || a == "--user":
			i++ // 跳过用户名参数值：本仿真只操作当前用户自己的 crontab，忽略 -u 的取值
		case strings.HasPrefix(a, "-"):
			// 忽略其他选项
		default:
			file = a
		}
	}

	switch {
	case list:
		content, err := e.fs.ReadFile(crontabPath)
		if err != nil || len(content) == 0 {
			return []byte("crontab: no crontab for " + user + "\n")
		}
		return content
	case remove:
		if _, err := e.fs.ReadFile(crontabPath); err != nil {
			return []byte("crontab: no crontab for " + user + "\n")
		}
		_ = e.fs.Remove(crontabPath)
		return nil
	case file != "":
		content, err := e.fs.ReadFile(absPath(cwd, file))
		if err != nil {
			return []byte(fmt.Sprintf("crontab: %s: No such file or directory\n", file))
		}
		if err := e.fs.WriteFile(crontabPath, content); err != nil {
			return []byte(fmt.Sprintf("crontab: %s\n", err))
		}
		return nil
	default:
		return []byte("crontab: usage error: no arguments permitted after this option\n")
	}
}

// userExistsInPasswd 检查 /etc/passwd 内容里是否已有该用户名的行。
func userExistsInPasswd(content []byte, name string) bool {
	for _, line := range strings.Split(string(content), "\n") {
		if fields := strings.SplitN(line, ":", 2); len(fields) > 0 && fields[0] == name {
			return true
		}
	}
	return false
}

// nextUID 扫描现有 /etc/passwd 找出下一个可用的普通用户 UID（从 1000 起）。
func nextUID(passwdContent []byte) int {
	max := 999
	for _, line := range strings.Split(string(passwdContent), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(fields[2]); err == nil && uid > max {
			max = uid
		}
	}
	return max + 1
}

// filterPasswdLines 去掉 passwd/shadow 内容里以 "name:" 开头的行；若 homeOut
// 非空指针，把该用户 passwd 行第 6 个字段（家目录）写回去，供 userdel -r 用。
func filterPasswdLines(content []byte, name string, homeOut *string) []byte {
	var kept []string
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) > 0 && fields[0] == name {
			if homeOut != nil && len(fields) >= 6 {
				*homeOut = fields[5]
			}
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return nil
	}
	return []byte(strings.Join(kept, "\n") + "\n")
}

// userAddCmd 仿真 useradd/adduser：往 /etc/passwd、/etc/shadow 各追加一行，
// 默认创建家目录（useradd 需要显式 -m，adduser 默认就建，和真实 Debian 行为
// 一致）。按调用名区分输出风格：useradd 成功时静默，adduser 打印 Debian 那套
// 啰嗦的 "Adding user ... / Adding new group ... " 提示。
// 简化：不写 /etc/group（大多数检测/取证价值集中在 passwd/shadow 上，加组
// 这块留空不影响可观测性）。
func (e *Executor) userAddCmd(bin string, args []string) []byte {
	var name, shell, home string
	system := false
	makeHome := bin == "adduser"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-m" || a == "--create-home":
			makeHome = true
		case a == "-M" || a == "--no-create-home":
			makeHome = false
		case a == "-r" || a == "--system":
			system = true
		case a == "-s" || a == "--shell":
			if i+1 < len(args) {
				i++
				shell = args[i]
			}
		case a == "-d" || a == "--home" || a == "--home-dir":
			if i+1 < len(args) {
				i++
				home = args[i]
			}
		case a == "--gecos":
			if i+1 < len(args) {
				i++ // 跳过 gecos 字段取值
			}
		case strings.HasPrefix(a, "-"):
			// 忽略其他选项（--disabled-password/--ingroup 等）
		default:
			if name == "" {
				name = a
			}
		}
	}
	if name == "" {
		return []byte(bin + ": usage error, no username given\n")
	}

	passwdContent, _ := e.fs.ReadFile("/etc/passwd")
	if userExistsInPasswd(passwdContent, name) {
		return []byte(fmt.Sprintf("%s: user '%s' already exists\n", bin, name))
	}
	if shell == "" {
		shell = "/bin/bash"
	}
	if home == "" {
		home = "/home/" + name
	}
	uid := nextUID(passwdContent)
	line := fmt.Sprintf("%s:x:%d:%d:%s:%s:%s\n", name, uid, uid, name, home, shell)
	_ = e.fs.WriteFile("/etc/passwd", append(passwdContent, []byte(line)...))

	shadowContent, _ := e.fs.ReadFile("/etc/shadow")
	shadowLine := fmt.Sprintf("%s:!:19800:0:99999:7:::\n", name) // "!" = 未设密码/锁定，与真实 useradd 默认一致
	_ = e.fs.WriteFile("/etc/shadow", append(shadowContent, []byte(shadowLine)...))

	if makeHome && !system {
		_ = e.fs.Mkdir(home, "drwxr-xr-x", name, name)
	}

	if bin != "adduser" {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Adding user `%s' ...\n", name)
	fmt.Fprintf(&b, "Adding new group `%s' (%d) ...\n", name, uid)
	fmt.Fprintf(&b, "Adding new user `%s' (%d) with group `%s' ...\n", name, uid, name)
	if makeHome && !system {
		fmt.Fprintf(&b, "Creating home directory `%s' ...\n", home)
		fmt.Fprintf(&b, "Copying files from `/etc/skel' ...\n")
	}
	return []byte(b.String())
}

// userDelCmd 仿真 userdel：从 /etc/passwd、/etc/shadow 中删掉匹配行；-r 额外
// 删除家目录；拒绝删除 root（与真实 userdel 的保护行为一致）。
func (e *Executor) userDelCmd(args []string) []byte {
	removeHome := false
	var name string
	for _, a := range args {
		switch {
		case a == "-r" || a == "--remove":
			removeHome = true
		case strings.HasPrefix(a, "-"):
		default:
			name = a
		}
	}
	if name == "" {
		return []byte("userdel: usage error, no username given\n")
	}
	passwdContent, _ := e.fs.ReadFile("/etc/passwd")
	if !userExistsInPasswd(passwdContent, name) {
		return []byte(fmt.Sprintf("userdel: user '%s' does not exist\n", name))
	}
	if name == "root" {
		return []byte("userdel: user 'root' is a member of the group 'root', which is the primary group of other users. Refusing to remove.\n")
	}
	var home string
	_ = e.fs.WriteFile("/etc/passwd", filterPasswdLines(passwdContent, name, &home))
	shadowContent, _ := e.fs.ReadFile("/etc/shadow")
	_ = e.fs.WriteFile("/etc/shadow", filterPasswdLines(shadowContent, name, nil))
	if removeHome && home != "" {
		_ = e.fs.RemoveAll(home)
	}
	return nil
}

// usermodCmd 仿真 usermod：只做用户存在性检查，真实改动（换 shell/加组等）
// 一律静默成功——与真实 usermod 无冲突时无输出的行为一致。LOGIN 在真实
// usermod 的用法里总是最后一个位置参数，因此"最后一个非选项 token"始终就是
// 用户名，不需要逐个识别每个选项各自带几个参数值。
func (e *Executor) usermodCmd(args []string) []byte {
	var name string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			name = a
		}
	}
	if name == "" {
		return []byte("usermod: usage error, no username given\n")
	}
	passwdContent, _ := e.fs.ReadFile("/etc/passwd")
	if !userExistsInPasswd(passwdContent, name) {
		return []byte(fmt.Sprintf("usermod: user '%s' does not exist\n", name))
	}
	return nil
}

// passwdCmd 仿真 passwd：真实 passwd 需要交互式隐藏输入两次密码确认，本仿真
// shell 没有这套机制（同 vi/nano 的限制）。这里只检查用户是否存在，给出与
// 真实工具一致的收尾提示；不真正改写 shadow 密码哈希——对可观测性没有影响，
// 命令原文（含尝试设置的新密码，如果直接跟在参数里）已经被完整记录。
func (e *Executor) passwdCmd(ctx *execCtx, args []string) []byte {
	name := ctx.user.Name // 不带用户名时改自己的密码
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			name = a
			break
		}
	}
	passwdContent, _ := e.fs.ReadFile("/etc/passwd")
	if !userExistsInPasswd(passwdContent, name) {
		return []byte(fmt.Sprintf("passwd: user '%s' does not exist\n", name))
	}
	return []byte("passwd: password updated successfully\n")
}

// serviceDesc 返回常见服务的描述文案，供 systemctl status 拼接输出。
func serviceDesc(svc string) string {
	switch svc {
	case "ssh", "sshd":
		return "OpenBSD Secure Shell server"
	case "cron":
		return "Regular background program processing daemon"
	case "rsyslog":
		return "System Logging Service"
	case "networking":
		return "Raise network interfaces"
	default:
		return svc
	}
}

// systemctlCmd 仿真 systemctl（Debian/Ubuntu 主流）与老式 service 封装。
// status 对已知常驻服务（ssh/cron/rsyslog/networking）给出 active(running)，
// 其余视为未安装；start/stop/restart/enable/disable 等改状态操作一律静默
// 成功，与真实 systemd 在无冲突场景下的输出一致。
func (e *Executor) systemctlCmd(bin string, args []string) []byte {
	var pos []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
		}
	}

	var sub, svc string
	if bin == "service" {
		// service <name> <sub>：与 systemctl 参数顺序相反
		if len(pos) < 1 {
			return []byte("Usage: service < option > | --status-all | [ service_name [ command ] ]\n")
		}
		svc = pos[0]
		if len(pos) > 1 {
			sub = pos[1]
		} else {
			sub = "status"
		}
	} else {
		if len(pos) == 0 {
			return nil
		}
		sub = pos[0]
		if len(pos) > 1 {
			svc = pos[1]
		}
	}
	svc = strings.TrimSuffix(svc, ".service")
	running := map[string]bool{"ssh": true, "sshd": true, "cron": true, "rsyslog": true, "networking": true}

	switch sub {
	case "status":
		if svc != "" && running[svc] {
			since := time.Now().Add(-72 * time.Hour).Format("Mon 2006-01-02 15:04:05 MST")
			return []byte(fmt.Sprintf("● %s.service - %s\n   Loaded: loaded (/lib/systemd/system/%s.service; enabled; vendor preset: enabled)\n   Active: active (running) since %s\n",
				svc, serviceDesc(svc), svc, since))
		}
		if bin == "service" {
			return []byte(fmt.Sprintf(" * %s is not running\n", svc))
		}
		return []byte(fmt.Sprintf("Unit %s.service could not be found.\n", svc))
	case "start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "daemon-reload", "force-reload":
		return nil
	case "list-units", "list-unit-files":
		return []byte("UNIT                    LOAD   ACTIVE SUB     DESCRIPTION\n" +
			"ssh.service             loaded active running OpenBSD Secure Shell server\n" +
			"cron.service            loaded active running Regular background program processing daemon\n")
	default:
		return []byte(fmt.Sprintf("Unknown operation '%s'.\n", sub))
	}
}

// iptablesCmd 仿真 iptables/ip6tables：-L/-S 给一份默认全通策略（新装云主机
// 的常见出厂状态），-F/-A/-I/-D/-N/-X 等改规则操作一律静默成功——真实攻击链
// 里 "iptables -F" 是部署矿机/后门前的标配收尾动作，这里让它跑通而不是 127。
func (e *Executor) iptablesCmd(args []string) []byte {
	for _, a := range args {
		switch a {
		case "-L", "--list":
			return []byte("Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\n" +
				"Chain FORWARD (policy ACCEPT)\ntarget     prot opt source               destination\n\n" +
				"Chain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n")
		case "-S", "--list-rules":
			return []byte("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n")
		}
	}
	return nil
}

// ufwCmd 仿真 Ubuntu 的 ufw：新装机器防火墙默认未启用；enable/disable/allow/
// deny 给出与真实 ufw 一致的确认文案（不维护真实规则状态）。
func (e *Executor) ufwCmd(args []string) []byte {
	if len(args) == 0 {
		return []byte("ERROR: Invalid syntax\n")
	}
	switch args[0] {
	case "status":
		return []byte("Status: inactive\n")
	case "enable":
		return []byte("Firewall is active and enabled on system startup\n")
	case "disable":
		return []byte("Firewall stopped and disabled on system startup\n")
	case "allow", "deny", "reject", "limit":
		return []byte("Rule added\n")
	case "delete":
		return []byte("Rule deleted\n")
	default:
		return []byte(fmt.Sprintf("ERROR: Invalid command '%s'\n", args[0]))
	}
}

func netstatCmd(args []string) []byte {
	joined := strings.Join(args, " ")
	listenOnly := strings.Contains(joined, "-l") || strings.Contains(joined, "--listening")
	if listenOnly {
		return []byte(netstatText)
	}
	var b strings.Builder
	b.WriteString("Active Internet connections (servers and established)\n")
	b.WriteString("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	b.WriteString(netstatBody)
	for i := 0; i < 2+rand.IntN(3); i++ {
		remote := fmt.Sprintf("%d.%d.%d.%d:%d",
			rand.IntN(220)+10, rand.IntN(255), rand.IntN(255), rand.IntN(254)+1, rand.IntN(60000)+1024)
		fmt.Fprintf(&b, "tcp        0      0 10.0.2.15:%d            %-20s ESTABLISHED 378/sshd\n",
			rand.IntN(60000)+40000, remote)
	}
	return []byte(b.String())
}

// netstatText 仿真 netstat -l（PID 与 ps 输出联动：sshd 378 / nginx 815 / mysqld 920）
const netstatText = `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
` + netstatBody

// netstatBody LISTEN 行主体（netstat 与 netstatCmd 共用）
const netstatBody = `tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      378/sshd
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      815/nginx
tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      815/nginx
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      920/mysqld
tcp6       0      0 :::22                   :::*                    LISTEN      378/sshd
`

// ssText 仿真 ss
const ssText = `Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      128         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=378,fd=3))
tcp   LISTEN 0      511         0.0.0.0:80         0.0.0.0:*    users:(("nginx",pid=815,fd=6))
tcp   LISTEN 0      128         127.0.0.1:3306     0.0.0.0:*    users:(("mysqld",pid=920,fd=17))
tcp   LISTEN 0      128                [::]:22            [::]:*    users:(("sshd",pid=378,fd=4))
`

// arpText 仿真 arp -a
const arpText = `Address                  HWtype  HWaddress           Flags Mask            Iface
10.0.2.2                 ether   52:54:00:12:35:02   C                     eth0
10.0.2.15                ether   08:00:27:ab:cd:ef   C                     eth0
`

// lastText 仿真 last
const lastText = `root     pts/0        10.0.2.5         Thu Aug 20 08:12   still logged in
root     pts/0        10.0.2.5         Thu Aug 20 07:45 - 08:10  (00:25)
root     pts/1        10.0.2.8         Wed Aug 19 22:30 - 23:05  (00:35)
wtmp begins Mon Jul  1 03:22:00 2024
`

// lastlogText 仿真 lastlog
const lastlogText = `Username         Port     From             Latest
root             pts/0    10.0.2.5         Thu Aug 20 08:12:20 2026
daemon                                     **Never logged in**
bin                                       **Never logged in**
nobody                                    **Never logged in**
`

// absPath 绝对化路径：绝对路径原样返回，相对路径拼接到 cwd
func absPath(cwd, p string) string {
	if strings.HasPrefix(p, "/") {
		return p
	}
	return joinPath(cwd, p)
}

// fnv32 字符串 FNV-1a 哈希（用于 stat 的确定性 inode 编号）
func fnv32(s string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(s))
	return h.Sum32()
}

// octalToPerm 将 3 位八进制模式转为 9 字符权限串（如 "755"→"rwxr-xr-x"）；非法返回 ""
func octalToPerm(mode string) string {
	if len(mode) > 3 {
		mode = mode[len(mode)-3:]
	}
	n := 0
	for _, c := range mode {
		if c < '0' || c > '7' {
			return ""
		}
		n = n*8 + int(c-'0')
	}
	ds := [3]int{n / 64 % 8, n / 8 % 8, n % 8}
	var b []byte
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			mask := 4 >> j // 读/写/执行
			if ds[i]&mask != 0 {
				b = append(b, []byte("rwx")[j])
			} else {
				b = append(b, '-')
			}
		}
	}
	return string(b)
}

// globMatch 简单通配符匹配（支持 * ? []），用于 find -name
func globMatch(pattern, s string) bool {
	pi, si := 0, 0
	for pi < len(pattern) {
		switch pattern[pi] {
		case '*':
			if pi == len(pattern)-1 {
				return true
			}
			for si <= len(s) {
				if globMatch(pattern[pi+1:], s[si:]) {
					return true
				}
				si++
			}
			return false
		case '?':
			if si >= len(s) {
				return false
			}
			pi++
			si++
		case '[':
			end := pi + 1
			for end < len(pattern) && pattern[end] != ']' {
				end++
			}
			if end < len(pattern) && si < len(s) {
				if strings.ContainsRune(pattern[pi+1:end], rune(s[si])) {
					pi = end + 1
					si++
					continue
				}
			}
			return false
		default:
			if si >= len(s) || pattern[pi] != s[si] {
				return false
			}
			pi++
			si++
		}
	}
	return si == len(s)
}

func (e *Executor) ps(ctx *execCtx, args []string) []byte {
	if len(args) > 0 && (args[0] == "-ef" || args[0] == "-aux") {
		return psFull(ctx.user)
	}
	return []byte(`  PID TTY          TIME CMD
  402 pts/0    00:00:00 bash
  410 pts/0    00:00:00 ps
`)
}

// preview 截取输出前 200 字节作为摘要
func preview(b []byte) string {
	const maxPreview = 200
	if len(b) > maxPreview {
		return string(b[:maxPreview]) + "...(truncated)"
	}
	return string(b)
}

// --- 解析辅助 ---

type logicToken struct {
	op  string
	cmd string
}

// splitLogical 按 && 和 || 拆分（引号感知）
func splitLogical(s string) []logicToken {
	var tokens []logicToken
	last := 0
	op := ""
	var quote byte
	for i := 0; i+1 < len(s); {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			i++
			continue
		}
		if (s[i] == '&' && s[i+1] == '&') || (s[i] == '|' && s[i+1] == '|') {
			tokens = append(tokens, logicToken{op: op, cmd: s[last:i]})
			op = s[i : i+2]
			last = i + 2
			i += 2
			continue
		}
		i++
	}
	tokens = append(tokens, logicToken{op: op, cmd: s[last:]})
	return tokens
}

// splitTopLevel 按分隔符拆分（忽略引号内的分隔符）
func splitTopLevel(s string, sep byte) []string {
	var parts []string
	start := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// tokenize 引号感知的命令分词
func tokenize(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == ' ' || c == '\t':
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func joinPath(cwd, p string) string {
	if p == "." {
		return cwd
	}
	if strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	if p == "/" {
		return "/"
	}
	return strings.TrimSuffix(cwd, "/") + "/" + p
}
