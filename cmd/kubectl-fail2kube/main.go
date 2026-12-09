package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

const (
	outputTable = "table"
	outputJSON  = "json"
)

// commonFlags holds standard kubectl plugin flags shared across subcommands.
type commonFlags struct {
	kubeconfig    string
	kubeContext   string
	namespace     string
	allNamespaces bool
	output        string
}

func (c *commonFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&c.kubeconfig, "kubeconfig", c.kubeconfig, "Path to the kubeconfig file to use for CLI requests.")
	fs.StringVar(&c.kubeContext, "context", c.kubeContext, "The name of the kubeconfig context to use.")
	fs.StringVar(&c.namespace, "namespace", c.namespace, "Kubernetes namespace to scope the request.")
	fs.StringVar(&c.namespace, "n", c.namespace, "Kubernetes namespace to scope the request (shorthand).")
	fs.BoolVar(&c.allNamespaces, "all-namespaces", c.allNamespaces, "List resources across all namespaces.")
	fs.BoolVar(&c.allNamespaces, "A", c.allNamespaces, "List resources across all namespaces (shorthand).")
	fs.StringVar(&c.output, "output", c.output, "Output format: table or json.")
	fs.StringVar(&c.output, "o", c.output, "Output format: table or json (shorthand).")
}

func (c *commonFlags) validateOutput() error {
	if c.output == "" {
		c.output = outputTable
	}
	switch c.output {
	case outputTable, outputJSON:
		return nil
	default:
		return fmt.Errorf("invalid output format %q: must be %q or %q", c.output, outputTable, outputJSON)
	}
}

// App encapsulates dependencies for the kubectl-fail2kube CLI to enable testing.
type App struct {
	ClientFactory func(kubeconfig, kubeContext string) (client.Client, string, error)
	Stdout        io.Writer
	Stderr        io.Writer
	Now           func() time.Time
}

func newDefaultApp() *App {
	return &App{
		ClientFactory: buildKubeClient,
		Stdout:        os.Stdout,
		Stderr:        os.Stderr,
		Now:           time.Now,
	}
}

func buildScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(v1alpha1.AddToScheme(s))
	return s
}

func buildKubeClient(kubeconfig, kubeContext string) (client.Client, string, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		loadingRules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{}
	if kubeContext != "" {
		overrides.CurrentContext = kubeContext
	}

	clientCfg := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides)
	ns, _, err := clientCfg.Namespace()
	if err != nil || ns == "" {
		ns = "default"
	}

	restCfg, err := clientCfg.ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("load kubeconfig: %w", err)
	}

	c, err := client.New(restCfg, client.Options{Scheme: buildScheme()})
	if err != nil {
		return nil, "", fmt.Errorf("create kubernetes client: %w", err)
	}
	return c, ns, nil
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) getClientAndNamespace(cf *commonFlags) (client.Client, string, error) {
	c, defaultNS, err := a.ClientFactory(cf.kubeconfig, cf.kubeContext)
	if err != nil {
		return nil, "", err
	}
	ns := cf.namespace
	if ns == "" {
		ns = defaultNS
	}
	if ns == "" {
		ns = "default"
	}
	return c, ns, nil
}

// Run executes the CLI with the provided arguments (excluding argv[0]).
func (a *App) Run(ctx context.Context, args []string) error {
	common := commonFlags{output: outputTable}
	rootFS := flag.NewFlagSet("kubectl-fail2kube", flag.ContinueOnError)
	rootFS.SetOutput(a.Stderr)
	common.bind(rootFS)
	rootFS.Usage = func() {
		a.printUsage(a.Stderr)
	}

	if err := rootFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	rest := rootFS.Args()
	if len(rest) == 0 {
		a.printUsage(a.Stdout)
		return nil
	}

	subcmd := rest[0]
	subArgs := rest[1:]

	switch subcmd {
	case "status":
		return a.runStatus(ctx, common, subArgs)
	case "ban":
		return a.runBan(ctx, common, subArgs)
	case "unban":
		return a.runUnban(ctx, common, subArgs)
	case "list":
		return a.runList(ctx, common, subArgs)
	case "history":
		return a.runHistory(ctx, common, subArgs)
	case "help":
		a.printUsage(a.Stdout)
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q (expected one of: status, ban, unban, list, history)", subcmd)
	}
}

func (a *App) printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  kubectl fail2kube <command> [arguments] [flags]

Commands:
  status [policy-name]   Show BanPolicy jail status (and active bans for a specific policy)
  ban <ip-or-cidr>       Manually ban an IP address or CIDR under a BanPolicy
  unban <ip-or-cidr>     Remove active ban(s) for an IP address or CIDR from a BanPolicy
  list                   List active BannedIP objects
  history [policy-name]  Show recent ban history from BanPolicy status.recentBans

Common Flags:
  --kubeconfig string    Path to the kubeconfig file to use
  --context string       The name of the kubeconfig context to use
  -n, --namespace string Kubernetes namespace (defaults to current context namespace)
  -A, --all-namespaces   List resources across all namespaces
  -o, --output string    Output format: table or json (default "table")
`)
}

// parseInterspersedFlags parses flags that may appear before or after positional arguments,
// matching standard kubectl CLI ergonomics while using only stdlib flag.
func parseInterspersedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positionals []string
	remaining := args
	for len(remaining) > 0 {
		if err := fs.Parse(remaining); err != nil {
			return nil, err
		}
		unparsed := fs.Args()
		if len(unparsed) == 0 {
			break
		}
		if unparsed[0] == "--" {
			positionals = append(positionals, unparsed[1:]...)
			break
		}
		// If the first unparsed arg starts with "-", fs.Parse already stopped on an unknown flag or error;
		// treat non-flag token as positional and continue parsing flags after it.
		if strings.HasPrefix(unparsed[0], "-") && unparsed[0] != "-" {
			return nil, fmt.Errorf("unexpected flag %q", unparsed[0])
		}
		positionals = append(positionals, unparsed[0])
		remaining = unparsed[1:]
	}
	return positionals, nil
}

func main() {
	app := newDefaultApp()
	if err := app.Run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
