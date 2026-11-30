package shell

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"math/big"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ===== 会话内建：export / unset / alias / unalias / read / type / command =====

// exportCmd 仿真 export：支持 `export NAME=value`（可多个）、`export NAME`（标记导出，
// 本仿真里变量本身已全局可见，标记与不标记无差别，静默成功）。变量写入会话状态，
// 同会话后续 $NAME 展开与 env 输出都会读到（展开链见 parse.go 的 expandConfig）。
func (e *Executor) exportCmd(ctx *execCtx, args []string) []byte {
	if len(args) == 0 {
		// 无参 export：真实 bash 打印所有导出变量，这里输出会话变量（与 env 一致）
		vars := e.allVars(ctx.sessionID)
		if len(vars) == 0 {
			return nil
		}
		keys := make([]string, 0, len(vars))
		for k := range vars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&b, "declare -x %s=%q\n", k, vars[k])
		}
		return []byte(b.String())
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue // -p/-n 等选项简化忽略
		}
		if i := strings.Index(a, "="); i > 0 {
			e.setVar(ctx.sessionID, a[:i], a[i+1:])
		}
		// 裸名字：bash 里是标记导出，本仿真变量天然可见，无需额外处理
	}
	return nil
}

// unsetCmd 仿真 unset：删除会话变量
func (e *Executor) unsetCmd(ctx *execCtx, args []string) []byte {
	var names []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		names = append(names, a)
	}
	if len(names) > 0 {
		e.unsetVars(ctx.sessionID, names...)
	}
	return nil
}

// aliasCmd 仿真 alias：无参列出、NAME='value' 定义、NAME 查询
func (e *Executor) aliasCmd(ctx *execCtx, args []string) []byte {
	if len(args) == 0 {
		aliases := e.allAliases(ctx.sessionID)
		if len(aliases) == 0 {
			return nil
		}
		keys := make([]string, 0, len(aliases))
		for k := range aliases {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&b, "alias %s='%s'\n", k, aliases[k])
		}
		return []byte(b.String())
	}
	var b strings.Builder
	for _, a := range args {
		if i := strings.Index(a, "="); i > 0 {
			name, val := a[:i], a[i+1:]
			val = strings.Trim(val, "'\"")
			e.setAlias(ctx.sessionID, name, val)
			continue
		}
		if v, ok := e.getAlias(ctx.sessionID, a); ok {
			fmt.Fprintf(&b, "alias %s='%s'\n", a, v)
		} else {
			fmt.Fprintf(&b, "bash: alias: %s: not found\n", a)
		}
	}
	return []byte(b.String())
}

// unaliasCmd 仿真 unalias：-a 全删，否则删除指定别名
func (e *Executor) unaliasCmd(ctx *execCtx, args []string) []byte {
	for _, a := range args {
		if a == "-a" {
			for k := range e.allAliases(ctx.sessionID) {
				e.unsetAliases(ctx.sessionID, k)
			}
			continue
		}
		if !strings.HasPrefix(a, "-") {
			e.unsetAliases(ctx.sessionID, a)
		}
	}
	return nil
}

// readCmd 仿真 read：本仿真 shell 无真实交互式 stdin，`read NAME` 读到 EOF，
// 变量被置为空串，返回 exit 1（与真实 bash 在 EOF 时一致）。攻击者脚本里
// 常见的 `read -r line < file` 重定向场景由重定向逻辑处理，这里只做最小行为。
func (e *Executor) readCmd(ctx *execCtx, args []string) (int, []byte) {
	var name string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			name = a
			break
		}
	}
	if name == "" {
		name = "REPLY"
	}
	e.setVar(ctx.sessionID, name, "")
	return 1, nil
}

// typeCmd/commandCmd 仿真 type/command -v：查询命令来源（内建 / 外部路径 / 别名）
func (e *Executor) typeCmd(ctx *execCtx, args []string) []byte {
	var b strings.Builder
	for _, name := range args {
		if strings.HasPrefix(name, "-") {
			continue
		}
		b.Write(e.describeCommand(ctx, name))
	}
	return []byte(b.String())
}

func (e *Executor) commandCmd(ctx *execCtx, args []string) []byte {
	sub := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	if sub == "-v" || sub == "-V" {
		return e.typeCmd(ctx, args[1:])
	}
	return nil
}

func (e *Executor) describeCommand(ctx *execCtx, name string) []byte {
	if v, ok := e.getAlias(ctx.sessionID, name); ok {
		return []byte(fmt.Sprintf("%s is aliased to `%s'\n", name, v))
	}
	switch name {
	case "cd", "pwd", "echo", "printf", "export", "unset", "alias", "unalias",
		"read", "type", "command", "history", "true", "false", "exit", "logout", "set":
		return []byte(fmt.Sprintf("%s is a shell builtin\n", name))
	}
	if p, ok := knownPaths[name]; ok {
		if strings.Contains(p, "builtin") {
			return []byte(fmt.Sprintf("%s is a shell builtin\n", name))
		}
		return []byte(fmt.Sprintf("%s is %s\n", name, p))
	}
	// vnet 里的网络命令也算外部命令
	switch name {
	case "ping", "curl", "wget", "nc", "ncat", "traceroute", "ifconfig", "ip",
		"dig", "nslookup", "host", "route", "ssh", "scp", "sftp", "telnet", "ftp":
		return []byte(fmt.Sprintf("%s is /usr/bin/%s\n", name, name))
	}
	return []byte(fmt.Sprintf("bash: type: %s: not found\n", name))
}

// ===== 路径工具 =====

func basenameCmd(args []string) []byte {
	var p, suffix string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if p == "" {
			p = a
		} else if suffix == "" {
			suffix = a
		}
	}
	if p == "" {
		return []byte("\n")
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return []byte("/\n")
	}
	base := path.Base(p)
	if suffix != "" && strings.HasSuffix(base, suffix) {
		base = strings.TrimSuffix(base, suffix)
	}
	return []byte(base + "\n")
}

func dirnameCmd(args []string) []byte {
	p := "/"
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			p = a
			break
		}
	}
	if p == "" {
		p = "."
	}
	return []byte(path.Dir(p) + "\n")
}

// readlinkCmd 读取符号链接目标；-f/-e 解析到最终路径（realpath 语义）
func (e *Executor) readlinkCmd(cwd string, args []string) []byte {
	canonical := false
	var targets []string
	for _, a := range args {
		switch {
		case a == "-f" || a == "-e" || a == "-m":
			canonical = true
		case strings.HasPrefix(a, "-"):
		default:
			targets = append(targets, a)
		}
	}
	var b strings.Builder
	for _, t := range targets {
		full := absPath(cwd, t)
		if canonical {
			if _, ok := e.fs.Resolve(full); ok {
				fmt.Fprintf(&b, "%s\n", full)
			}
			continue
		}
		if target, err := e.fs.Readlink(full); err == nil {
			fmt.Fprintf(&b, "%s\n", target)
		}
	}
	return []byte(b.String())
}

// realpathCmd 输出规范化绝对路径，路径需存在
func (e *Executor) realpathCmd(cwd string, args []string) []byte {
	var b strings.Builder
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		full := absPath(cwd, a)
		if _, ok := e.fs.Resolve(full); ok {
			fmt.Fprintf(&b, "%s\n", full)
		} else {
			fmt.Fprintf(&b, "realpath: %s: No such file or directory\n", a)
		}
	}
	return []byte(b.String())
}

// ===== 文本/算术工具 =====

// seqCmd 仿真 seq：支持 `seq N` / `seq FIRST LAST` / `seq FIRST INCREMENT LAST` 及 -s/-w
func seqCmd(args []string) []byte {
	sep, equalWidth := " ", false
	var nums []int
	for _, a := range args {
		switch {
		case a == "-s" || a == "--separator":
			continue // -s 的取值由下一个参数处理，简化用默认空格
		case strings.HasPrefix(a, "-s"):
			sep = strings.TrimPrefix(a, "-s")
			sep = strings.TrimPrefix(sep, "=")
		case a == "-w" || a == "--equal-width":
			equalWidth = true
		case strings.HasPrefix(a, "-"):
		default:
			if n, err := strconv.Atoi(a); err == nil {
				nums = append(nums, n)
			}
		}
	}
	if len(nums) == 0 {
		return nil
	}
	start, step, end := 1, 1, nums[0]
	switch len(nums) {
	case 2:
		start, end = nums[0], nums[1]
	case 3:
		start, step, end = nums[0], nums[1], nums[2]
	}
	if step == 0 {
		return []byte("seq: invalid Zero increment value\n")
	}
	var vals []int
	if step > 0 {
		for v := start; v <= end && len(vals) < 100000; v += step {
			vals = append(vals, v)
		}
	} else {
		for v := start; v >= end && len(vals) < 100000; v += step {
			vals = append(vals, v)
		}
	}
	width := 0
	if equalWidth && len(vals) > 0 {
		width = len(strconv.Itoa(vals[0]))
		if len(strconv.Itoa(vals[len(vals)-1])) > width {
			width = len(strconv.Itoa(vals[len(vals)-1]))
		}
	}
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		s := strconv.Itoa(v)
		if width > len(s) {
			s = strings.Repeat("0", width-len(s)) + s
		}
		parts = append(parts, s)
	}
	return []byte(strings.Join(parts, sep) + "\n")
}

// diffCmd 仿真 diff：对比两个 VFS 文件，输出统一 diff 风格的简要行
func (e *Executor) diffCmd(cwd string, args []string) []byte {
	var files []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	if len(files) < 2 {
		return []byte("diff: missing operand\n")
	}
	a, errA := e.fs.ReadFile(absPath(cwd, files[0]))
	b, errB := e.fs.ReadFile(absPath(cwd, files[1]))
	if errA != nil || errB != nil {
		return []byte(fmt.Sprintf("diff: %s: No such file or directory\n", files[0]))
	}
	la, lb := strings.Split(strings.TrimRight(string(a), "\n"), "\n"), strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	var out []string
	max := len(la)
	if len(lb) > max {
		max = len(lb)
	}
	for i := 0; i < max; i++ {
		var x, y string
		if i < len(la) {
			x = la[i]
		}
		if i < len(lb) {
			y = lb[i]
		}
		if x != y {
			if i < len(la) {
				out = append(out, fmt.Sprintf("%d:%s", i+1, x))
			}
			if i < len(lb) {
				out = append(out, fmt.Sprintf("%d:%s", i+1, y))
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// nlCmd 仿真 nl：给输入加行号（过滤器场景由 runFilter 处理，单命令读文件）
func (e *Executor) nlCmd(cwd string, args []string) []byte {
	var pathArg string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			pathArg = a
			break
		}
	}
	if pathArg == "" {
		return nil
	}
	data, err := e.fs.ReadFile(absPath(cwd, pathArg))
	if err != nil {
		return []byte(fmt.Sprintf("nl: %s: No such file or directory\n", pathArg))
	}
	return []byte(numberLines(string(data)))
}

func numberLines(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	var b strings.Builder
	for i, l := range lines {
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, l)
	}
	return b.String()
}

// pasteCmd 仿真 paste：按行并列拼接多个文件，默认以 tab 分隔
func (e *Executor) pasteCmd(cwd string, args []string) []byte {
	delim := "\t"
	var files []string
	for _, a := range args {
		switch {
		case a == "-d" || a == "--delimiters":
			continue
		case strings.HasPrefix(a, "-d"):
			delim = strings.TrimPrefix(strings.TrimPrefix(a, "-d"), "=")
		case strings.HasPrefix(a, "-"):
		default:
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		return nil
	}
	var cols [][]string
	for _, f := range files {
		data, err := e.fs.ReadFile(absPath(cwd, f))
		if err != nil {
			return []byte(fmt.Sprintf("paste: %s: No such file or directory\n", f))
		}
		cols = append(cols, strings.Split(strings.TrimRight(string(data), "\n"), "\n"))
	}
	max := 0
	for _, c := range cols {
		if len(c) > max {
			max = len(c)
		}
	}
	var b strings.Builder
	for i := 0; i < max; i++ {
		parts := make([]string, 0, len(cols))
		for _, c := range cols {
			if i < len(c) {
				parts = append(parts, c[i])
			} else {
				parts = append(parts, "")
			}
		}
		fmt.Fprintf(&b, "%s\n", strings.Join(parts, delim))
	}
	return []byte(b.String())
}

// joinCmd 仿真 join：按首个字段连接两个已排序文件的行
func (e *Executor) joinCmd(cwd string, args []string) []byte {
	var files []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	if len(files) < 2 {
		return []byte("join: missing operand\n")
	}
	read := func(f string) []string {
		data, err := e.fs.ReadFile(absPath(cwd, f))
		if err != nil {
			return nil
		}
		return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	}
	a, b := read(files[0]), read(files[1])
	var out []string
	for _, la := range a {
		ka := strings.Fields(la)
		if len(ka) == 0 {
			continue
		}
		for _, lb := range b {
			kb := strings.Fields(lb)
			if len(kb) > 0 && kb[0] == ka[0] {
				out = append(out, strings.TrimSpace(la+" "+strings.TrimPrefix(lb, kb[0])))
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// commCmd 仿真 comm：比较两个已排序文件，输出三列（仅A/仅B/共有）
func (e *Executor) commCmd(cwd string, args []string) []byte {
	var suppress [3]bool
	var files []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
			for _, c := range a[1:] {
				switch c {
				case '1':
					suppress[0] = true
				case '2':
					suppress[1] = true
				case '3':
					suppress[2] = true
				}
			}
		case !strings.HasPrefix(a, "-"):
			files = append(files, a)
		}
	}
	if len(files) < 2 {
		return []byte("comm: missing operand\n")
	}
	read := func(f string) []string {
		data, err := e.fs.ReadFile(absPath(cwd, f))
		if err != nil {
			return nil
		}
		return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	}
	a, b := read(files[0]), read(files[1])
	setB := map[string]bool{}
	for _, l := range b {
		setB[l] = true
	}
	setA := map[string]bool{}
	for _, l := range a {
		setA[l] = true
	}
	var b1, b2, b3 strings.Builder
	for _, l := range a {
		if setB[l] {
			if !suppress[2] {
				b3.WriteString(l + "\n")
			}
		} else if !suppress[0] {
			b1.WriteString(l + "\n")
		}
	}
	for _, l := range b {
		if !setA[l] && !suppress[1] {
			b2.WriteString(l + "\n")
		}
	}
	return []byte(b1.String() + b2.String() + b3.String())
}

// exprCmd 仿真 expr：支持整数四则运算、比较与字符串长度
func exprCmd(args []string) []byte {
	if len(args) == 0 {
		return nil
	}
	// 中缀表达式（如 expr 3 + 4 \* 5）→ 用简易栈求值
	var rpn []string
	var ops []string
	prec := map[string]int{"+": 1, "-": 1, "*": 2, "/": 2, "%": 2}
	toInt := func(s string) int64 {
		v, _ := strconv.ParseInt(s, 10, 64)
		return v
	}
	for _, a := range args {
		switch a {
		case "(", ")":
		case "+", "-", "*", "/", "%", "\\*", "\\/":
			op := strings.TrimPrefix(a, "\\")
			for len(ops) > 0 && ops[len(ops)-1] != "(" && prec[ops[len(ops)-1]] >= prec[op] {
				rpn = append(rpn, ops[len(ops)-1])
				ops = ops[:len(ops)-1]
			}
			ops = append(ops, op)
		case "<", ">", "<=", ">=", "=", "!=":
			rpn = append(rpn, a)
			for len(ops) > 0 {
				rpn = append(rpn, ops[len(ops)-1])
				ops = ops[:len(ops)-1]
			}
		default:
			if a == "length" {
				rpn = append(rpn, "length")
			} else {
				rpn = append(rpn, a)
			}
		}
	}
	for len(ops) > 0 {
		rpn = append(rpn, ops[len(ops)-1])
		ops = ops[:len(ops)-1]
	}
	var stack []string
	for _, tok := range rpn {
		switch tok {
		case "+", "-", "*", "/", "%":
			if len(stack) < 2 {
				return []byte("expr: syntax error\n")
			}
			b, a := toInt(stack[len(stack)-1]), toInt(stack[len(stack)-2])
			stack = stack[:len(stack)-2]
			var r int64
			switch tok {
			case "+":
				r = a + b
			case "-":
				r = a - b
			case "*":
				r = a * b
			case "/":
				if b == 0 {
					return []byte("expr: division by zero\n")
				}
				r = a / b
			case "%":
				if b == 0 {
					return []byte("expr: division by zero\n")
				}
				r = a % b
			}
			stack = append(stack, strconv.FormatInt(r, 10))
		case "=", "!=", "<", ">", "<=", ">=":
			if len(stack) < 2 {
				return []byte("expr: syntax error\n")
			}
			b, a := stack[len(stack)-1], stack[len(stack)-2]
			stack = stack[:len(stack)-2]
			cmp := strings.Compare(a, b)
			ai, aerr := strconv.ParseInt(a, 10, 64)
			bi, berr := strconv.ParseInt(b, 10, 64)
			if aerr == nil && berr == nil {
				if ai < bi {
					cmp = -1
				} else if ai > bi {
					cmp = 1
				} else {
					cmp = 0
				}
			}
			var ok bool
			switch tok {
			case "=":
				ok = cmp == 0
			case "!=":
				ok = cmp != 0
			case "<":
				ok = cmp < 0
			case ">":
				ok = cmp > 0
			case "<=":
				ok = cmp <= 0
			case ">=":
				ok = cmp >= 0
			}
			if ok {
				stack = append(stack, "1")
			} else {
				stack = append(stack, "0")
			}
		case "length":
			if len(stack) < 1 {
				return []byte("expr: syntax error\n")
			}
			s := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stack = append(stack, strconv.Itoa(len(s)))
		default:
			stack = append(stack, tok)
		}
	}
	if len(stack) == 0 {
		return []byte("expr: syntax error\n")
	}
	return []byte(stack[len(stack)-1] + "\n")
}

// bcCmd 仿真 bc：极简计算器，逐行求值算术表达式（支持大整数）
func bcCmd(args []string) []byte {
	expr := strings.Join(args, " ")
	if expr == "" {
		return nil
	}
	expr = strings.ReplaceAll(expr, " ", "")
	// 用 math/big 做四则运算，按优先级手工解析（仅 +-*/% 和括号）
	val, ok := evalBigExpr(expr)
	if !ok {
		return []byte("0\n")
	}
	return []byte(val.String() + "\n")
}

// evalBigExpr 递归下降解析大整数四则表达式
func evalBigExpr(s string) (*big.Int, bool) {
	p := &bigParser{s: s}
	v := p.expr()
	if p.pos != len(p.s) || p.bad {
		return nil, false
	}
	return v, true
}

type bigParser struct {
	s   string
	pos int
	bad bool
}

func (p *bigParser) expr() *big.Int {
	v := p.term()
	for p.pos < len(p.s) && (p.s[p.pos] == '+' || p.s[p.pos] == '-') {
		op := p.s[p.pos]
		p.pos++
		r := p.term()
		if op == '+' {
			v.Add(v, r)
		} else {
			v.Sub(v, r)
		}
	}
	return v
}

func (p *bigParser) term() *big.Int {
	v := p.factor()
	for p.pos < len(p.s) && (p.s[p.pos] == '*' || p.s[p.pos] == '/' || p.s[p.pos] == '%') {
		op := p.s[p.pos]
		p.pos++
		r := p.factor()
		switch op {
		case '*':
			v.Mul(v, r)
		case '/':
			if r.Sign() == 0 {
				p.bad = true
			} else {
				v.Quo(v, r)
			}
		case '%':
			if r.Sign() == 0 {
				p.bad = true
			} else {
				v.Rem(v, r)
			}
		}
	}
	return v
}

func (p *bigParser) factor() *big.Int {
	if p.pos >= len(p.s) || p.bad {
		return big.NewInt(0)
	}
	if p.s[p.pos] == '(' {
		p.pos++
		v := p.expr()
		if p.pos < len(p.s) && p.s[p.pos] == ')' {
			p.pos++
		} else {
			p.bad = true
		}
		return v
	}
	if p.s[p.pos] == '-' {
		p.pos++
		v := p.factor()
		return v.Neg(v)
	}
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
		p.pos++
	}
	if start == p.pos {
		p.bad = true
		return big.NewInt(0)
	}
	v, ok := new(big.Int).SetString(p.s[start:p.pos], 10)
	if !ok {
		p.bad = true
		return big.NewInt(0)
	}
	return v
}

// ddCmd 仿真 dd：解析 if/of/bs/count 参数，从 VFS 读源、写目标（不做真实块设备）
func (e *Executor) ddCmd(cwd string, args []string) []byte {
	var in, out string
	var bs, count int64 = 512, 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") && strings.Contains(a, "=") {
			kv := strings.SplitN(a, "=", 2)
			switch kv[0] {
			case "if":
				in = kv[1]
			case "of":
				out = kv[1]
			case "bs", "count":
				n, _ := strconv.ParseInt(kv[1], 10, 64)
				if kv[0] == "bs" {
					bs = n
				} else {
					count = n
				}
			}
		}
	}
	var data []byte
	if in != "" {
		d, err := e.fs.ReadFile(absPath(cwd, in))
		if err != nil {
			return []byte(fmt.Sprintf("dd: failed to open '%s': No such file or directory\n", in))
		}
		data = d
	}
	if count > 0 {
		limit := bs * count
		if int64(len(data)) > limit {
			data = data[:limit]
		}
	}
	if out != "" {
		_ = e.fs.WriteFile(absPath(cwd, out), data)
	}
	records := int64(len(data)) / bs
	if int64(len(data))%bs != 0 {
		records++
	}
	return []byte(fmt.Sprintf("%d+%d records in\n%d+%d records out\n%d bytes copied, 0.001 s, %.1f MB/s\n",
		records, 0, records, 0, len(data), float64(len(data))/1000/0.001))
}

// ===== 系统信息 =====

// lscpuCmd 仿真 lscpu（与 /proc/cpuinfo 一致：单核 Xeon E5-2680 v4）
func lscpuCmd() []byte {
	return []byte(`Architecture:        x86_64
CPU op-mode(s):      32-bit, 64-bit
Byte Order:          Little Endian
CPU(s):              1
On-line CPU(s) list: 0
Thread(s) per core:  1
Core(s) per socket:  1
Socket(s):           1
Vendor ID:           GenuineIntel
Model name:          Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
CPU MHz:             2399.996
Hypervisor vendor:   KVM
Virtualization type: full
`)
}

func nprocCmd() []byte { return []byte("1\n") }

// lsblkCmd 仿真 lsblk（与 df/mount 一致的单盘布局）
func lsblkCmd() []byte {
	return []byte(`NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT
sda      8:0    0   40G  0 disk
├─sda1   8:1    0 39.9G  0 part /
└─sda2   8:2    0  100M  0 part /boot/efi
sr0     11:0    1  1024M  0 rom
`)
}

// getentCmd 仿真 getent：从 VFS 的 /etc/passwd、/etc/group 查询条目
func (e *Executor) getentCmd(cwd string, args []string) []byte {
	db, key := "", ""
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if db == "" {
			db = a
		} else if key == "" {
			key = a
		}
	}
	file := ""
	switch db {
	case "passwd":
		file = "/etc/passwd"
	case "group":
		file = "/etc/group"
	case "hosts":
		file = "/etc/hosts"
	default:
		return nil
	}
	content, err := e.fs.ReadFile(file)
	if err != nil {
		return nil
	}
	if key == "" {
		return content
	}
	var out []string
	for _, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(line, key+":") || line == key {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// ===== 用户组管理 =====

// groupaddCmd 仿真 groupadd：往 /etc/group 追加一行，支持 -g GID
func (e *Executor) groupaddCmd(args []string) []byte {
	var name string
	gid := 0
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-g" && i+1 < len(args):
			i++
			gid, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(args[i], "-"):
		default:
			name = args[i]
		}
	}
	if name == "" {
		return []byte("groupadd: usage error, no group name given\n")
	}
	content, _ := e.fs.ReadFile("/etc/group")
	if groupExists(content, name) {
		return []byte(fmt.Sprintf("groupadd: group '%s' already exists\n", name))
	}
	if gid == 0 {
		gid = nextGID(content)
	}
	_ = e.fs.WriteFile("/etc/group", append(content, []byte(fmt.Sprintf("%s:x:%d:\n", name, gid))...))
	return nil
}

func groupExists(content []byte, name string) bool {
	for _, line := range strings.Split(string(content), "\n") {
		if f := strings.SplitN(line, ":", 2); len(f) > 0 && f[0] == name {
			return true
		}
	}
	return false
}

func nextGID(content []byte) int {
	max := 999
	for _, line := range strings.Split(string(content), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 {
			if g, err := strconv.Atoi(f[2]); err == nil && g > max {
				max = g
			}
		}
	}
	return max + 1
}

// groupdelCmd 仿真 groupdel：从 /etc/group 删除指定组
func (e *Executor) groupdelCmd(args []string) []byte {
	var name string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			name = a
			break
		}
	}
	if name == "" {
		return []byte("groupdel: usage error, no group name given\n")
	}
	content, _ := e.fs.ReadFile("/etc/group")
	var kept []string
	found := false
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, name+":") {
			found = true
			continue
		}
		kept = append(kept, line)
	}
	if !found {
		return []byte(fmt.Sprintf("groupdel: group '%s' does not exist\n", name))
	}
	_ = e.fs.WriteFile("/etc/group", []byte(strings.Join(kept, "\n")+"\n"))
	return nil
}

// groupmodCmd 仿真 groupmod：-n 改名、-g 改 GID
func (e *Executor) groupmodCmd(args []string) []byte {
	var oldName, newName string
	var newGID int
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-n" && i+1 < len(args):
			i++
			newName = args[i]
		case args[i] == "-g" && i+1 < len(args):
			i++
			newGID, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(args[i], "-"):
		default:
			oldName = args[i]
		}
	}
	if oldName == "" {
		return []byte("groupmod: usage error, no group name given\n")
	}
	content, _ := e.fs.ReadFile("/etc/group")
	lines := strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	found := false
	for i, line := range lines {
		f := strings.Split(line, ":")
		if len(f) < 3 || f[0] != oldName {
			continue
		}
		found = true
		if newName != "" {
			f[0] = newName
		}
		if newGID > 0 {
			f[2] = strconv.Itoa(newGID)
		}
		lines[i] = strings.Join(f, ":")
	}
	if !found {
		return []byte(fmt.Sprintf("groupmod: group '%s' does not exist\n", oldName))
	}
	_ = e.fs.WriteFile("/etc/group", []byte(strings.Join(lines, "\n")+"\n"))
	return nil
}

// ===== 电源 / 密钥 =====

// powerCmd 仿真 reboot/shutdown/halt/poweroff：本仿真 shell 不会真的重启机器，
// 只输出与真实系统一致的通知文本（攻击者脚本里的收尾动作能跑完而不是 command not found）。
func powerCmd(bin string, args []string) []byte {
	switch bin {
	case "reboot":
		return []byte("Broadcast message from root@localhost (pts/0) (Mon 2026-01-01 00:00:00 UTC):\n\nThe system is going down for reboot NOW!\n")
	case "halt":
		return []byte("Broadcast message from root@localhost (pts/0) (Mon 2026-01-01 00:00:00 UTC):\n\nThe system is going down for system halt NOW!\n")
	case "poweroff":
		return []byte("Broadcast message from root@localhost (pts/0) (Mon 2026-01-01 00:00:00 UTC):\n\nThe system is going down for power off NOW!\n")
	case "shutdown":
		when := "now"
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				when = a
				break
			}
		}
		return []byte(fmt.Sprintf("Broadcast message from root@localhost (pts/0):\n\nThe system is going down for system halt at %s!\n", when))
	}
	return nil
}

// sshKeygenCmd 仿真 ssh-keygen：在指定路径生成一对看似真实的 SSH 公钥/私钥文件
func (e *Executor) sshKeygenCmd(cwd string, args []string) []byte {
	var file string
	quiet := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-f" && i+1 < len(args):
			i++
			file = args[i]
		case args[i] == "-q":
			quiet = true
		case strings.HasPrefix(args[i], "-"):
		}
	}
	if file == "" {
		return []byte("Generating public/private rsa key pair.\nEnter file in which to save the key (/root/.ssh/id_rsa): \n")
	}
	pub := absPath(cwd, file+".pub")
	priv := absPath(cwd, file)
	keyBody := "AAAAC3NzaC1lZDI1NTE5AAAAILpVN7mA6QvO0vKsQ1Yh+9nWl9sXm2OaJt2pKzVq1Q=="
	_ = e.fs.WriteFile(pub, []byte("ssh-ed25519 "+keyBody+" root@localhost\n"))
	_ = e.fs.WriteFile(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"+keyBody+"\n-----END OPENSSH PRIVATE KEY-----\n"))
	if quiet {
		return nil
	}
	return []byte("Generating public/private rsa key pair.\n" +
		"Your identification has been saved in " + file + "\n" +
		"Your public key has been saved in " + file + ".pub\n" +
		"The key fingerprint is:\nSHA256:abc123def456 root@localhost\n")
}

// lnCmd 仿真 ln：-s 建符号链接；默认建硬链接（VFS 里以复制内容近似），
// -f 覆盖已存在目标。
func (e *Executor) lnCmd(ctx *execCtx, cwd string, args []string) []byte {
	sym, force := false, false
	var targets []string
	for _, a := range args {
		switch {
		case a == "-s" || a == "--symbolic":
			sym = true
		case a == "-f" || a == "--force":
			force = true
		case strings.HasPrefix(a, "-"):
		default:
			targets = append(targets, a)
		}
	}
	if len(targets) < 2 {
		return []byte("ln: missing destination file operand\n")
	}
	last := targets[len(targets)-1]
	srcs := targets[:len(targets)-1]
	dst := absPath(cwd, last)
	// 目标已有同名时按 -f 决定是否覆盖
	if _, exists := e.fs.Lstat(dst); exists && force {
		_ = e.fs.Remove(dst)
	}
	var b strings.Builder
	if sym {
		for _, s := range srcs {
			if err := e.fs.Symlink(s, dst); err != nil {
				fmt.Fprintf(&b, "ln: failed to create symbolic link '%s': %s\n", last, err)
			}
		}
		return []byte(b.String())
	}
	// 硬链接简化为复制内容（VFS 节点模型无 inode 共享，行为对外一致）
	if len(srcs) > 1 && !e.fs.IsDir(dst) {
		return []byte(fmt.Sprintf("ln: target '%s' is not a directory\n", last))
	}
	for _, s := range srcs {
		srcFull := absPath(cwd, s)
		target := dst
		if e.fs.IsDir(dst) {
			target = path.Join(dst, path.Base(s))
		}
		if force {
			_ = e.fs.Remove(target)
		}
		if err := e.fs.Copy(srcFull, target); err != nil {
			fmt.Fprintf(&b, "ln: failed to create hard link '%s': %s\n", target, err)
		}
	}
	return []byte(b.String())
}

// editorCmd 仿真 vi/vim/nano：无真实全屏模态终端，按"打开文件展示内容"近似。
// 文件存在时输出前 20 行（像打开编辑器看到的内容），不存在时按新建空文件处理。
func (e *Executor) editorCmd(cwd string, args []string) []byte {
	var file string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			file = a
			break
		}
	}
	if file == "" {
		return nil
	}
	full := absPath(cwd, file)
	data, err := e.fs.ReadFile(full)
	if err != nil {
		return nil // 新文件：真实编辑器进入空缓冲，无输出
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 20 {
		lines = lines[:20]
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// tmuxCmd 仿真 screen/tmux：无真实终端复用器，给出会话列表占位输出
func tmuxCmd(bin string, args []string) []byte {
	for _, a := range args {
		if a == "ls" || a == "list-sessions" || a == "-ls" {
			return []byte("0: bash* (1 panes) [80x24]\n")
		}
	}
	if len(args) == 0 {
		return []byte(fmt.Sprintf("%s: missing subcommand (use 'ls' to list sessions)\n", bin))
	}
	return nil
}

// jobsCmd 列出会话的伪后台进程
func (e *Executor) jobsCmd(ctx *execCtx) []byte {
	procs := e.listBgProcs(ctx.sessionID)
	if len(procs) == 0 {
		return nil
	}
	var b strings.Builder
	for i, p := range procs {
		fmt.Fprintf(&b, "[%d]+  Running                 %s\n", i+1, p.cmd)
	}
	return []byte(b.String())
}

// killCmd 仿真 kill：支持 PID 与 %N 作业号，命中则终止并静默成功，否则报错
func (e *Executor) killCmd(ctx *execCtx, args []string) []byte {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue // -9 等信号参数忽略
		}
		if !e.killBgProc(ctx.sessionID, a) {
			return []byte(fmt.Sprintf("bash: kill: %s: no such job\n", a))
		}
	}
	return nil
}

// pkillCmd/killallCmd 按命令名终止伪后台进程，未命中时 exit 1（真实 pkill/killall 行为）
func (e *Executor) pkillCmd(ctx *execCtx, args []string) (int, []byte) {
	var name string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		name = a
		break
	}
	if name == "" {
		return 1, nil
	}
	if e.killBgByName(ctx.sessionID, name) == 0 {
		return 1, nil
	}
	return 0, nil
}

// zipCmd 仿真 zip：把若干 VFS 文件打包成 zip（真实 zip 字节流），支持 -r 收集目录。
func (e *Executor) zipCmd(cwd string, args []string) []byte {
	var archive string
	var files []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-"):
			// -r/-q/-9 等选项简化忽略
		case archive == "":
			archive = a
		default:
			files = append(files, a)
		}
	}
	if archive == "" || len(files) == 0 {
		return []byte("zip: missing archive or file operand\n")
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	count := 0
	for _, f := range files {
		full := absPath(cwd, f)
		data, err := e.fs.ReadFile(full)
		if err != nil {
			continue
		}
		w, err := zw.Create(path.Base(f))
		if err != nil {
			continue
		}
		if _, err := w.Write(data); err != nil {
			continue
		}
		count++
	}
	if err := zw.Close(); err != nil {
		return []byte(fmt.Sprintf("zip error: %v\n", err))
	}
	if count == 0 {
		return []byte("zip: nothing to do\n")
	}
	_ = e.fs.WriteFile(absPath(cwd, archive), zbuf.Bytes())
	var b strings.Builder
	fmt.Fprintf(&b, "  adding: %s (deflated)\n", strings.Join(files, "\n  adding: "))
	fmt.Fprintf(&b, "zip: created %s (%d files)\n", archive, count)
	return []byte(b.String())
}

// unzipCmd 仿真 unzip：-l 列出归档内容，否则解包到 -d 指定目录（默认 cwd）。
func (e *Executor) unzipCmd(cwd string, args []string) []byte {
	listOnly := false
	dir := ""
	var archive string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-l" || args[i] == "-Z":
			listOnly = true
		case args[i] == "-d" && i+1 < len(args):
			i++
			dir = args[i]
		case strings.HasPrefix(args[i], "-"):
		case archive == "":
			archive = args[i]
		}
	}
	if archive == "" {
		return []byte("unzip: missing archive operand\n")
	}
	data, err := e.fs.ReadFile(absPath(cwd, archive))
	if err != nil {
		return []byte(fmt.Sprintf("unzip: cannot find or open %s\n", archive))
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return []byte(fmt.Sprintf("unzip: cannot find or open %s\n", archive))
	}
	if listOnly {
		var b strings.Builder
		b.WriteString("Archive:  " + archive + "\n")
		b.WriteString("  Length  Name\n")
		b.WriteString(" --------  ----\n")
		var total int64
		for _, f := range zr.File {
			fmt.Fprintf(&b, " %8d  %s\n", f.UncompressedSize64, f.Name)
			total += int64(f.UncompressedSize64)
		}
		fmt.Fprintf(&b, " --------       -------\n %8d       %d files\n", total, len(zr.File))
		return []byte(b.String())
	}
	outDir := cwd
	if dir != "" {
		outDir = absPath(cwd, dir)
		if !e.fs.IsDir(outDir) {
			_ = e.fs.Mkdir(outDir, "drwxr-xr-x", "root", "root")
		}
	}
	var b strings.Builder
	b.WriteString("Archive:  " + archive + "\n")
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		var fbuf bytes.Buffer
		_, _ = fbuf.ReadFrom(rc)
		_ = rc.Close()
		target := path.Join(outDir, path.Base(f.Name))
		_ = e.fs.WriteFile(target, fbuf.Bytes())
		fmt.Fprintf(&b, "  inflating: %s\n", f.Name)
	}
	return []byte(b.String())
}

// bzip2Cmd 仿真 bzip2：用 gzip 字节流近似压缩（魔数与真实 bzip2 不同，但保证
// 压缩→解压往返一致、file 探测不再是纯文本）。-d 解压，-k 保留源文件。
func (e *Executor) bzip2Cmd(cwd string, args []string) []byte {
	decompress, keep := false, false
	var files []string
	for _, a := range args {
		switch {
		case a == "-d" || a == "--decompress":
			decompress = true
		case a == "-k" || a == "--keep":
			keep = true
		case strings.HasPrefix(a, "-"):
		default:
			files = append(files, a)
		}
	}
	var b strings.Builder
	for _, f := range files {
		full := absPath(cwd, f)
		if decompress {
			if !strings.HasSuffix(f, ".bz2") {
				fmt.Fprintf(&b, "bzip2: %s: no .bz2 suffix -- ignored\n", f)
				continue
			}
			data, err := e.fs.ReadFile(full)
			if err != nil {
				fmt.Fprintf(&b, "bzip2: can't open input file %s\n", f)
				continue
			}
			result, err := gunzipBytes(data)
			if err != nil {
				fmt.Fprintf(&b, "bzip2: %s: file is corrupt\n", f)
				continue
			}
			_ = e.fs.WriteFile(absPath(cwd, strings.TrimSuffix(f, ".bz2")), result)
			if !keep {
				_ = e.fs.Remove(full)
			}
		} else {
			data, err := e.fs.ReadFile(full)
			if err != nil {
				fmt.Fprintf(&b, "bzip2: can't open input file %s\n", f)
				continue
			}
			result, _ := gzipBytes(data)
			_ = e.fs.WriteFile(absPath(cwd, f+".bz2"), result)
			if !keep {
				_ = e.fs.Remove(full)
			}
		}
	}
	return []byte(b.String())
}

// xzCmd 仿真 xz：与 bzip2 同策略，用 gzip 字节流近似做压缩/解压往返。
func (e *Executor) xzCmd(cwd string, args []string) []byte {
	decompress, keep := false, false
	var files []string
	for _, a := range args {
		switch {
		case a == "-d" || a == "--decompress" || a == "-dk":
			decompress = true
		case a == "-k" || a == "--keep":
			keep = true
		case strings.HasPrefix(a, "-"):
		default:
			files = append(files, a)
		}
	}
	var b strings.Builder
	for _, f := range files {
		full := absPath(cwd, f)
		if decompress {
			if !strings.HasSuffix(f, ".xz") {
				fmt.Fprintf(&b, "xz: %s: no .xz suffix -- ignored\n", f)
				continue
			}
			data, err := e.fs.ReadFile(full)
			if err != nil {
				fmt.Fprintf(&b, "xz: %s: No such file or directory\n", f)
				continue
			}
			result, err := gunzipBytes(data)
			if err != nil {
				fmt.Fprintf(&b, "xz: %s: file is corrupt\n", f)
				continue
			}
			_ = e.fs.WriteFile(absPath(cwd, strings.TrimSuffix(f, ".xz")), result)
			if !keep {
				_ = e.fs.Remove(full)
			}
		} else {
			data, err := e.fs.ReadFile(full)
			if err != nil {
				fmt.Fprintf(&b, "xz: %s: No such file or directory\n", f)
				continue
			}
			result, _ := gzipBytes(data)
			_ = e.fs.WriteFile(absPath(cwd, f+".xz"), result)
			if !keep {
				_ = e.fs.Remove(full)
			}
		}
	}
	return []byte(b.String())
}

func gzipBytes(data []byte) ([]byte, error) {
	var zbuf bytes.Buffer
	zw := gzip.NewWriter(&zbuf)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return zbuf.Bytes(), nil
}

func gunzipBytes(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_, err = out.ReadFrom(zr)
	_ = zr.Close()
	return out.Bytes(), err
}

// nohupCmd 仿真 nohup：透传被包装命令的输出，提示信息写到 stderr（本仿真合并到输出）。
func (e *Executor) nohupCmd(ctx *execCtx, cwd string, args []string) (int, []byte) {
	if len(args) == 0 {
		return 0, []byte("nohup: missing operand\n")
	}
	_, code, o := e.execOne(ctx, cwd, args, nil)
	return code, o
}

// timeoutCmd 仿真 timeout：本仿真命令不会真实挂起，直接执行一次被包装命令并透传结果。
func (e *Executor) timeoutCmd(ctx *execCtx, cwd string, args []string) (int, []byte) {
	var cmdArgs []string
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && (i == 0 || strings.HasPrefix(args[i-1], "-")) {
			continue // 跳过时长参数（第一个非选项参数）
		}
		cmdArgs = append(cmdArgs, a)
	}
	if len(cmdArgs) == 0 {
		return 0, nil
	}
	_, code, o := e.execOne(ctx, cwd, cmdArgs, nil)
	return code, o
}

// ===== 延时/后台 辅助 =====

// sleepCmd 仿真 sleep：不真实阻塞（避免攻击者用 sleep 10000 占住会话 goroutine），
// 直接返回成功；真实 sleep 也无输出。
func sleepCmd(args []string) []byte {
	_ = time.Now() // 保留 time 依赖，后续可在此接入计时事件
	return nil
}
