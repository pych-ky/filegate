// Development commands for constructing scan and update artifacts.
package main

import (
	"context"
	"flag"

	"filegate.local/filegate/internal/buildtools"
)

// emitBuild prints the build result or reports its failure.
func emitBuild(result map[string]any, err error) int {
	if err != nil {
		return fail(err)
	}
	return emit(result)
}

// buildScan constructs a scan build from the supplied baseline and proof.
func buildScan(repo string, args []string) int {
	options := buildtools.BuildOptions{Repository: repo}
	flags := flag.NewFlagSet("build-scan", flag.ContinueOnError)
	flags.StringVar(&options.Baseline, "baseline", "", "verified readonly baseline workspace")
	flags.StringVar(&options.BaselineProof, "baseline-proof", "", "baseline construction proof")
	flags.StringVar(&options.NativeProof, "native-proof", "", "native monitor proof")
	flags.StringVar(&options.NativeBinary, "native-binary", "", "new qualified native binary, otherwise the verified baseline binary")
	flags.StringVar(&options.FreshclamBinary, "freshclam-binary", "", "fixed Go/cgo adapter binary")
	flags.StringVar(&options.FreshclamBuild, "freshclam-build", "", "adapter build receipt")
	flags.StringVar(&options.Verification, "verification", "", "shared verification root")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		options.Baseline == "" || options.BaselineProof == "" || options.NativeProof == "" ||
		options.FreshclamBinary == "" || options.FreshclamBuild == "" {
		return 2
	}
	return emitBuild(buildtools.BuildScan(context.Background(), options))
}

// buildHost also serves build-guest, which may additionally replace the fixed replaceable guest binaries in the copied image, and
// build-inspector, which may also replace the ZIP inspector binaries and the reviewed ZIP contract.
func buildHost(repo string, args []string, name string) int {
	options := buildtools.BuildOptions{Repository: repo, GuestFixtures: name == "build-guest", Inspector: name == "build-inspector"}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.StringVar(&options.Baseline, "baseline", "", "existing scan build workspace")
	flags.StringVar(&options.NativeProof, "native-proof", "", "native monitor proof of the baseline build")
	flags.StringVar(&options.NativeBinary, "native-binary", "", "new qualified native binary")
	flags.StringVar(&options.ReplacementNativeProof, "replacement-native-proof", "", "native monitor proof of the new binary")
	flags.StringVar(&options.Verification, "verification", "", "shared verification root")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		options.Baseline == "" || options.NativeProof == "" || (options.NativeBinary == "") != (options.ReplacementNativeProof == "") {
		return 2
	}
	return emitBuild(buildtools.BuildHost(context.Background(), options))
}

// buildUpdate constructs the official update runtime from pinned inputs.
func buildUpdate(repo string, args []string) int {
	options := buildtools.BuildOptions{Repository: repo}
	flags := flag.NewFlagSet("build-update", flag.ContinueOnError)
	flags.StringVar(&options.BaselineBuild, "baseline-build", "", "derived Go scan build receipt")
	flags.StringVar(&options.AdapterBuild, "adapter-build", "", "fixed adapter artifact directory")
	flags.StringVar(&options.NativeProof, "proof", "", "native monitor proof")
	flags.StringVar(&options.Out, "out", "", "new external output")
	flags.StringVar(&options.FreshclamBinary, "freshclam-binary", "", "fixed Go/cgo adapter binary")
	flags.StringVar(&options.FreshclamBuild, "freshclam-build", "", "adapter build receipt")
	flags.StringVar(&options.ReuseRegistration, "reuse-registration", "", "identical Go update artifact registration")
	flags.StringVar(&options.Verification, "verification", "", "shared verification root")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		options.BaselineBuild == "" || options.AdapterBuild == "" || options.NativeProof == "" || options.Out == "" ||
		options.FreshclamBinary == "" || options.FreshclamBuild == "" {
		return 2
	}
	return emitBuild(buildtools.BuildUpdate(context.Background(), options))
}

// buildUpdateHost derives a host build while reusing the registered update guest.
func buildUpdateHost(repo string, args []string) int {
	options := buildtools.BuildOptions{Repository: repo}
	flags := flag.NewFlagSet("build-update-host", flag.ContinueOnError)
	flags.StringVar(&options.ParentRegistration, "parent-registration", "", "registered normal update runtime")
	flags.StringVar(&options.NativeBinary, "native-binary", "", "new qualified native binary")
	flags.StringVar(&options.ReplacementNativeProof, "replacement-native-proof", "", "native monitor proof of the new binary")
	flags.StringVar(&options.Out, "out", "", "new external output")
	flags.StringVar(&options.Verification, "verification", "", "shared verification root")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		options.ParentRegistration == "" || options.Out == "" || (options.NativeBinary == "") != (options.ReplacementNativeProof == "") {
		return 2
	}
	return emitBuild(buildtools.BuildUpdateHost(context.Background(), options))
}

// buildFreshclam builds the offline adapter or checks its pinned inputs.
func buildFreshclam(repo string, args []string) int {
	options := buildtools.BuildOptions{Repository: repo}
	flags := flag.NewFlagSet("build-freshclam", flag.ContinueOnError)
	flags.StringVar(&options.Verification, "verification", "", "pinned local build-input root")
	flags.StringVar(&options.Out, "out", "", "new external output")
	flags.BoolVar(&options.CheckInputs, "inputs-only", false, "verify pinned offline compiler closure without starting a container")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		options.Verification == "" || (options.Out == "" && !options.CheckInputs) {
		return 2
	}
	result, err := buildtools.BuildFreshclam(context.Background(), options)
	if result != nil {
		if code := emit(result); code != 0 {
			return code
		}
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
