package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
)

type options struct {
	baseConfig          string
	outDir              string
	tag                 string
	repeat              int
	shards              int64
	nodes               int64
	consensus           string
	brokers             int64
	txNumber            int64
	txInjectionSpeed    int64
	blockIntervalMs     int64
	blockLimit          int64
	networkBandwidthBps int64
	networkLatencyMs    int64
	epochDuration       int64
	txSourceSeed        int64
	brokerSelectionSeed int64
	relayFallback       bool
	maliciousRatio      float64
	maliciousBehavior   string
	proofTimeoutMs      int64
	initialLiquidity    int64
	initialReputation   int64
	reputationMax       int64
	minReputation       int64
	reputationReward    int64
	reputationPenalty   int64
	logLevel            string
	timeout             time.Duration
	cleanData           bool
	skipBuild           bool
	portBase            int
	supervisorPort      int
	moduleRoot          string
}

type runMeta struct {
	Tag                string        `json:"tag"`
	Repeat             int           `json:"repeat"`
	Params             paramSnapshot `json:"params"`
	StartedAt          time.Time     `json:"started_at"`
	DurationSeconds    float64       `json:"duration_seconds"`
	TimedOut           bool          `json:"timed_out"`
	SupervisorExitCode int           `json:"supervisor_exit_code"`
	SupervisorErr      string        `json:"supervisor_err,omitempty"`
	ConfigPath         string        `json:"config_path"`
	IPTablePath        string        `json:"ip_table_path"`
	ResultsDir         string        `json:"results_dir"`
}

type paramSnapshot struct {
	Shards              int64   `json:"shards"`
	Nodes               int64   `json:"nodes"`
	Consensus           string  `json:"consensus"`
	Brokers             int64   `json:"brokers"`
	TxNumber            int64   `json:"tx_number"`
	TxInjectionSpeed    int64   `json:"tx_injection_speed"`
	BlockIntervalMs     int64   `json:"block_interval_ms"`
	BlockLimit          int64   `json:"block_limit"`
	NetworkBandwidthBps int64   `json:"network_bandwidth_bps"`
	NetworkLatencyMs    int64   `json:"network_latency_ms"`
	EpochDuration       int64   `json:"epoch_duration"`
	TxSourceSeed        int64   `json:"tx_source_seed"`
	BrokerSelectionSeed int64   `json:"broker_selection_seed"`
	EnableRelayFallback bool    `json:"enable_relay_fallback"`
	MaliciousRatio      float64 `json:"malicious_broker_ratio"`
	MaliciousBehavior   string  `json:"malicious_behavior"`
	ProofTimeoutMs      int64   `json:"proof_timeout_ms"`
	InitialLiquidity    int64   `json:"initial_liquidity"`
	InitialReputation   int64   `json:"initial_reputation"`
	ReputationMax       int64   `json:"reputation_max"`
	MinReputation       int64   `json:"min_reputation"`
	ReputationReward    int64   `json:"reputation_reward"`
	ReputationPenalty   int64   `json:"reputation_penalty"`
	LogLevel            string  `json:"log_level"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "benchrunner:", err)
		os.Exit(1)
	}
}

func registerFlags(fs *flag.FlagSet, opts *options) {
	fs.StringVar(&opts.baseConfig, "base-config", "config.yaml", "path to the base config.yaml")
	fs.StringVar(&opts.outDir, "out", "bench_results", "output directory for benchmark runs")
	fs.StringVar(&opts.tag, "tag", "brokerchain", "benchmark group name (results go to <out>/<tag>/run_XX)")
	fs.IntVar(&opts.repeat, "repeat", 1, "number of repeated runs")
	fs.Int64Var(&opts.shards, "shards", 0, "number of shards (0 keeps the base config value)")
	fs.Int64Var(&opts.nodes, "nodes", 0, "number of nodes per shard (0 keeps the base config value)")
	fs.StringVar(&opts.consensus, "consensus", "",
		"consensus type: static_relay, static_broker, clpa_relay, clpa_broker, rf_broker, rf_clpa (empty keeps base)")
	fs.Int64Var(&opts.brokers, "brokers", 0, "number of brokers (0 keeps base)")
	fs.Int64Var(&opts.txNumber, "tx-number", 0, "total injected transactions (0 keeps base)")
	fs.Int64Var(&opts.txInjectionSpeed, "tx-injection-speed", 0, "transactions injected per second (0 keeps base)")
	fs.Int64Var(&opts.blockIntervalMs, "block-interval", 0, "block interval in ms (0 keeps base)")
	fs.Int64Var(&opts.blockLimit, "block-limit", 0, "maximum transactions per block (0 keeps base)")
	fs.Int64Var(&opts.networkBandwidthBps, "network-bandwidth-bps", -1, "per-direction link bits/s (-1 keeps base, 0 unlimited)")
	fs.Int64Var(&opts.networkLatencyMs, "network-latency-ms", -1, "one-way propagation delay in ms (-1 keeps base, 0 no added delay)")
	fs.Int64Var(&opts.epochDuration, "epoch-duration", 0, "epoch duration in seconds (0 keeps base)")
	fs.Int64Var(&opts.txSourceSeed, "tx-source-seed", -1, "synthetic tx source seed (negative keeps base)")
	fs.Int64Var(&opts.brokerSelectionSeed, "broker-selection-seed", -1, "broker selection seed (negative keeps base)")
	fs.BoolVar(&opts.relayFallback, "relay-fallback", false,
		"enable static_broker relay fallback (default false for pure BrokerChain)")
	fs.Float64Var(&opts.maliciousRatio, "malicious-broker-ratio", -1,
		"fraction of malicious brokers alpha, 0..1 (negative keeps base)")
	fs.StringVar(&opts.maliciousBehavior, "malicious-behavior", "",
		"malicious broker behavior: mixed, drop, value (empty keeps base)")
	fs.Int64Var(&opts.proofTimeoutMs, "proof-timeout-ms", 0,
		"RF proof timeout in ms (0 keeps base)")
	fs.Int64Var(&opts.initialLiquidity, "initial-liquidity", 0,
		"RF broker initial liquidity L (0 keeps base)")
	fs.Int64Var(&opts.initialReputation, "initial-reputation", 0,
		"RF broker initial reputation (0 keeps base)")
	fs.Int64Var(&opts.reputationMax, "reputation-max", 0,
		"RF broker maximum reputation (0 keeps base)")
	fs.Int64Var(&opts.minReputation, "min-reputation", 0,
		"RF broker minimum reputation before exclusion (0 keeps base)")
	fs.Int64Var(&opts.reputationReward, "reputation-reward", 0,
		"RF reputation reward per honest tx (0 keeps base)")
	fs.Int64Var(&opts.reputationPenalty, "reputation-penalty", 0,
		"RF reputation penalty per malicious proof (0 keeps base)")
	fs.StringVar(&opts.logLevel, "log-level", "warn", "node log level: debug, info, warn, error (empty keeps base)")
	fs.DurationVar(&opts.timeout, "timeout", 30*time.Minute, "maximum wall-clock time per run")
	fs.BoolVar(&opts.cleanData, "clean-data", true, "remove bolt/trie databases after each run")
	fs.BoolVar(&opts.skipBuild, "skip-build", false, "skip building consensusnode and supervisor binaries")
	fs.IntVar(&opts.portBase, "port-base", 32217, "base TCP port for consensus nodes")
	fs.IntVar(&opts.supervisorPort, "supervisor-port", 38800, "TCP port for the supervisor")
	fs.StringVar(&opts.moduleRoot, "module-root", ".", "module root directory (contains go.mod)")
}

func run(args []string) error {
	opts := options{}
	fs := flag.NewFlagSet("benchrunner", flag.ContinueOnError)
	registerFlags(fs, &opts)

	if err := fs.Parse(args); err != nil {
		return err
	}

	if opts.repeat <= 0 {
		return fmt.Errorf("repeat must be positive, got %d", opts.repeat)
	}
	if opts.networkBandwidthBps < -1 || opts.networkLatencyMs < -1 {
		return fmt.Errorf("network settings must be nonnegative or -1 to keep base config")
	}

	root, err := filepath.Abs(opts.moduleRoot)
	if err != nil {
		return fmt.Errorf("resolve module root: %w", err)
	}

	if _, err = os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return fmt.Errorf("module root %s does not contain go.mod: %w", root, err)
	}

	opts.moduleRoot = root

	baseCfgPath := opts.baseConfig
	if !filepath.IsAbs(baseCfgPath) {
		baseCfgPath = filepath.Join(root, baseCfgPath)
	}

	baseCfg, err := config.LoadConfig(baseCfgPath)
	if err != nil {
		return fmt.Errorf("load base config %s: %w", baseCfgPath, err)
	}

	outRoot, err := filepath.Abs(opts.outDir)
	if err != nil {
		return fmt.Errorf("resolve output dir: %w", err)
	}

	binDir := filepath.Join(outRoot, "bin")
	binConsensus, binSupervisor := binaryNames(binDir)

	if !opts.skipBuild {
		if err = buildBinaries(opts.moduleRoot, binConsensus, binSupervisor); err != nil {
			return err
		}
	} else {
		for _, bin := range []string{binConsensus, binSupervisor} {
			if _, err = os.Stat(bin); err != nil {
				return fmt.Errorf("binary %s not found (remove -skip-build or build it first): %w", bin, err)
			}
		}
	}

	for i := 1; i <= opts.repeat; i++ {
		runDir := filepath.Join(outRoot, opts.tag, fmt.Sprintf("run_%02d", i))
		if err = os.RemoveAll(runDir); err != nil {
			return fmt.Errorf("clean run dir %s: %w", runDir, err)
		}

		if err = os.MkdirAll(runDir, 0o755); err != nil {
			return fmt.Errorf("create run dir %s: %w", runDir, err)
		}

		meta, err := runOnce(baseCfg, opts, runDir, binConsensus, binSupervisor)
		if err != nil {
			return fmt.Errorf("run %d: %w", i, err)
		}

		fmt.Printf("run %d/%d finished in %.1fs (timed_out=%t, results=%s)\n",
			i, opts.repeat, meta.DurationSeconds, meta.TimedOut, meta.ResultsDir)
	}

	return nil
}

func binaryNames(binDir string) (string, string) {
	nameConsensus := "consensusnode"
	nameSupervisor := "supervisor"

	if runtime.GOOS == "windows" {
		nameConsensus += ".exe"
		nameSupervisor += ".exe"
	}

	return filepath.Join(binDir, nameConsensus), filepath.Join(binDir, nameSupervisor)
}

func buildBinaries(moduleRoot, binConsensus, binSupervisor string) error {
	if err := os.MkdirAll(filepath.Dir(binConsensus), 0o755); err != nil {
		return fmt.Errorf("create bin dir: %w", err)
	}

	builds := []struct {
		target string
		pkg    string
	}{
		{target: binConsensus, pkg: "./cmd/consensusnode"},
		{target: binSupervisor, pkg: "./cmd/supervisor"},
	}

	for _, b := range builds {
		cmd := exec.Command("go", "build", "-o", b.target, b.pkg)
		cmd.Dir = moduleRoot

		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("go build %s: %w\n%s", b.pkg, err, string(out))
		}
	}

	return nil
}

func applyOverrides(baseCfg *config.Config, opts options, runDir string) (*config.Config, paramSnapshot) {
	cfg := *baseCfg

	sys := cfg.GlobalSys
	if opts.shards > 0 {
		sys.ShardNum = opts.shards
	}

	if opts.nodes > 0 {
		sys.NodeNum = opts.nodes
	}

	if opts.consensus != "" {
		sys.ConsensusType = opts.consensus
	}

	if opts.blockLimit > 0 {
		sys.BlockSizeLimit = opts.blockLimit
	}

	if opts.logLevel != "" {
		sys.LogLevel = opts.logLevel
	}

	rf := sys.RFChainCfg
	if opts.maliciousRatio >= 0 {
		rf.MaliciousBrokerRatio = opts.maliciousRatio
	}

	if opts.maliciousBehavior != "" {
		rf.MaliciousBehavior = opts.maliciousBehavior
	}

	if opts.proofTimeoutMs > 0 {
		rf.ProofTimeoutMs = opts.proofTimeoutMs
	}

	if opts.initialLiquidity > 0 {
		rf.InitialLiquidity = opts.initialLiquidity
	}

	if opts.initialReputation > 0 {
		rf.InitialReputation = opts.initialReputation
	}

	if opts.reputationMax > 0 {
		rf.ReputationMax = opts.reputationMax
	}

	if opts.minReputation > 0 {
		rf.MinReputation = opts.minReputation
	}

	if opts.reputationReward > 0 {
		rf.ReputationReward = opts.reputationReward
	}

	if opts.reputationPenalty > 0 {
		rf.ReputationPenalty = opts.reputationPenalty
	}

	sys.RFChainCfg = rf

	expDir := filepath.Join(runDir, "exp")
	sys.LogDir = expDir

	cfg.GlobalSys = sys
	cfg.SystemCfg = sys
	if opts.networkBandwidthBps >= 0 {
		cfg.NetworkCfg.Bandwidth = opts.networkBandwidthBps
	}
	if opts.networkLatencyMs >= 0 {
		cfg.NetworkCfg.Latency = opts.networkLatencyMs
	}
	cfg.ConsensusNodeCfg.SystemCfg = sys

	if opts.txNumber > 0 {
		cfg.TxNumber = opts.txNumber
	}

	if opts.txInjectionSpeed > 0 {
		cfg.TxInjectionSpeed = opts.txInjectionSpeed
	}

	if opts.epochDuration > 0 {
		cfg.EpochDuration = opts.epochDuration
	}

	if opts.txSourceSeed >= 0 {
		cfg.TxSourceSeed = opts.txSourceSeed
	}

	if opts.brokerSelectionSeed >= 0 {
		cfg.BrokerSelectionSeed = opts.brokerSelectionSeed
	}

	if opts.brokers > 0 {
		cfg.BrokerNum = opts.brokers
	}

	cfg.EnableRelayFallback = opts.relayFallback
	cfg.ResultOutputDir = filepath.Join(expDir, "results")

	if cfg.BrokerFilePath != "" && !filepath.IsAbs(cfg.BrokerFilePath) {
		cfg.BrokerFilePath = filepath.Join(opts.moduleRoot, cfg.BrokerFilePath)
	}

	if cfg.TxSourceFile != "" && !filepath.IsAbs(cfg.TxSourceFile) {
		cfg.TxSourceFile = filepath.Join(opts.moduleRoot, cfg.TxSourceFile)
	}

	if opts.blockIntervalMs > 0 {
		cfg.BlockInterval = opts.blockIntervalMs
	}

	cfg.BlockRecordDir = filepath.Join(expDir, "block_record")
	cfg.FilePathDir = filepath.Join(expDir, "boltdb")
	cfg.LevelFilePathDir = filepath.Join(expDir, "trie_db")

	snapshot := paramSnapshot{
		Shards:              cfg.GlobalSys.ShardNum,
		Nodes:               cfg.GlobalSys.NodeNum,
		Consensus:           cfg.GlobalSys.ConsensusType,
		Brokers:             cfg.BrokerNum,
		TxNumber:            cfg.TxNumber,
		TxInjectionSpeed:    cfg.TxInjectionSpeed,
		BlockIntervalMs:     cfg.BlockInterval,
		BlockLimit:          cfg.GlobalSys.BlockSizeLimit,
		NetworkBandwidthBps: cfg.NetworkCfg.Bandwidth,
		NetworkLatencyMs:    cfg.NetworkCfg.Latency,
		EpochDuration:       cfg.EpochDuration,
		TxSourceSeed:        cfg.TxSourceSeed,
		BrokerSelectionSeed: cfg.BrokerSelectionSeed,
		EnableRelayFallback: cfg.EnableRelayFallback,
		MaliciousRatio:      cfg.GlobalSys.MaliciousBrokerRatio,
		MaliciousBehavior:   cfg.GlobalSys.MaliciousBehavior,
		ProofTimeoutMs:      cfg.GlobalSys.ProofTimeoutMs,
		InitialLiquidity:    cfg.GlobalSys.InitialLiquidity,
		InitialReputation:   cfg.GlobalSys.InitialReputation,
		ReputationMax:       cfg.GlobalSys.ReputationMax,
		MinReputation:       cfg.GlobalSys.MinReputation,
		ReputationReward:    cfg.GlobalSys.ReputationReward,
		ReputationPenalty:   cfg.GlobalSys.ReputationPenalty,
		LogLevel:            cfg.GlobalSys.LogLevel,
	}

	return &cfg, snapshot
}

func buildIPTable(shards, nodes int64, portBase, supervisorPort int) map[string]map[string]string {
	ipTable := make(map[string]map[string]string, shards+1)

	for s := int64(0); s < shards; s++ {
		shardKey := strconv.FormatInt(s, 10)
		ipTable[shardKey] = make(map[string]string, nodes)

		for n := int64(0); n < nodes; n++ {
			nodeKey := strconv.FormatInt(n, 10)
			port := portBase + int(s)*100 + int(n)*10
			ipTable[shardKey][nodeKey] = fmt.Sprintf("127.0.0.1:%d", port)
		}
	}

	supKey := strconv.FormatInt(nodetopo.SupervisorShardID, 10)
	ipTable[supKey] = map[string]string{
		"0": fmt.Sprintf("127.0.0.1:%d", supervisorPort),
	}

	return ipTable
}

type runningProc struct {
	name    string
	cmd     *exec.Cmd
	logFile *os.File
	done    chan struct{}

	mu      sync.Mutex
	waitErr error
}

func startProc(bin, name string, args []string, workDir, logDir string) (*runningProc, error) {
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, fmt.Errorf("create proc log dir: %w", err)
	}

	logFile, err := os.Create(filepath.Join(logDir, name+".log"))
	if err != nil {
		return nil, fmt.Errorf("create proc log file: %w", err)
	}

	cmd := exec.Command(bin, args...)
	cmd.Dir = workDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if err = cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("start %s: %w", name, err)
	}

	proc := &runningProc{
		name:    name,
		cmd:     cmd,
		logFile: logFile,
		done:    make(chan struct{}),
	}

	go func() {
		err := cmd.Wait()

		proc.mu.Lock()
		proc.waitErr = err
		proc.mu.Unlock()

		_ = logFile.Close()

		close(proc.done)
	}()

	return proc, nil
}

func (p *runningProc) kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
}

func (p *runningProc) err() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.waitErr
}

func runOnce(baseCfg *config.Config, opts options, runDir, binConsensus, binSupervisor string) (runMeta, error) {
	cfg, snapshot := applyOverrides(baseCfg, opts, runDir)
	if err := cfg.NetworkCfg.ValidateLinkSettings(); err != nil {
		return runMeta{}, fmt.Errorf("invalid network config: %w", err)
	}

	cfgPath := filepath.Join(runDir, "config.yaml")

	cfgBytes, err := yaml.Marshal(cfg)
	if err != nil {
		return runMeta{}, fmt.Errorf("marshal effective config: %w", err)
	}

	if err = os.WriteFile(cfgPath, cfgBytes, 0o644); err != nil {
		return runMeta{}, fmt.Errorf("write effective config: %w", err)
	}

	ipTable := buildIPTable(cfg.GlobalSys.ShardNum, cfg.GlobalSys.NodeNum, opts.portBase, opts.supervisorPort)

	ipBytes, err := json.MarshalIndent(ipTable, "", "  ")
	if err != nil {
		return runMeta{}, fmt.Errorf("marshal ip table: %w", err)
	}

	ipPath := filepath.Join(runDir, "ip_table.json")
	if err = os.WriteFile(ipPath, ipBytes, 0o644); err != nil {
		return runMeta{}, fmt.Errorf("write ip table: %w", err)
	}

	procLogDir := filepath.Join(runDir, "proc_logs")
	procs := make([]*runningProc, 0, cfg.GlobalSys.ShardNum*cfg.GlobalSys.NodeNum+1)

	cleanupProcs := func() {
		for _, p := range procs {
			p.kill()
		}
	}

	startedAt := time.Now()

	for s := int64(0); s < cfg.GlobalSys.ShardNum; s++ {
		for n := int64(0); n < cfg.GlobalSys.NodeNum; n++ {
			name := fmt.Sprintf("consensus_s%d_n%d", s, n)
			args := []string{
				"-shard_id", strconv.FormatInt(s, 10),
				"-node_id", strconv.FormatInt(n, 10),
				"-config", cfgPath,
				"-ip_table", ipPath,
			}

			p, err := startProc(binConsensus, name, args, opts.moduleRoot, procLogDir)
			if err != nil {
				cleanupProcs()
				return runMeta{}, err
			}

			procs = append(procs, p)
		}
	}

	supArgs := []string{
		"-shard_id", strconv.FormatInt(nodetopo.SupervisorShardID, 10),
		"-node_id", "0",
		"-config", cfgPath,
		"-ip_table", ipPath,
	}

	sup, err := startProc(binSupervisor, "supervisor", supArgs, opts.moduleRoot, procLogDir)
	if err != nil {
		cleanupProcs()
		return runMeta{}, err
	}

	timer := time.NewTimer(opts.timeout)
	defer timer.Stop()

	timedOut := false

	select {
	case <-sup.done:
	case <-timer.C:
		timedOut = true

		cleanupProcs()
		<-sup.done
	}

	supErr := sup.err()

	// Give consensus nodes a short grace period to exit after receiving the stop message.
	grace := time.NewTimer(15 * time.Second)
	defer grace.Stop()

waitNodes:
	for _, p := range procs {
		select {
		case <-p.done:
		case <-grace.C:
			break waitNodes
		}
	}

	cleanupProcs()

	// Wait for killed processes to release their files.
	killWait := time.NewTimer(5 * time.Second)
	defer killWait.Stop()

waitKilled:
	for _, p := range procs {
		select {
		case <-p.done:
		case <-killWait.C:
			break waitKilled
		}
	}

	elapsed := time.Since(startedAt).Seconds()

	if opts.cleanData {
		for _, dir := range []string{
			filepath.Join(runDir, "exp", "boltdb"),
			filepath.Join(runDir, "exp", "trie_db"),
		} {
			_ = os.RemoveAll(dir)
		}
	}

	meta := runMeta{
		Tag:             opts.tag,
		Repeat:          opts.repeat,
		Params:          snapshot,
		StartedAt:       startedAt,
		DurationSeconds: elapsed,
		TimedOut:        timedOut,
		ConfigPath:      cfgPath,
		IPTablePath:     ipPath,
		ResultsDir:      filepath.Join(runDir, "exp", "results"),
	}

	if supErr != nil {
		meta.SupervisorErr = supErr.Error()

		var exitErr *exec.ExitError
		if errors.As(supErr, &exitErr) {
			meta.SupervisorExitCode = exitErr.ExitCode()
		} else {
			meta.SupervisorExitCode = -1
		}
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return runMeta{}, fmt.Errorf("marshal run meta: %w", err)
	}

	if err = os.WriteFile(filepath.Join(runDir, "run_meta.json"), metaBytes, 0o644); err != nil {
		return runMeta{}, fmt.Errorf("write run meta: %w", err)
	}

	if timedOut {
		return meta, fmt.Errorf("run timed out after %s", opts.timeout)
	}

	if meta.SupervisorExitCode != 0 {
		return meta, fmt.Errorf("supervisor exited with code %d: %s", meta.SupervisorExitCode, meta.SupervisorErr)
	}

	return meta, nil
}
