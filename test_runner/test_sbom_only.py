from test_runner.workloads import WEBHOOK_MANIFEST, execute_100_runs, run_kubectl


def main() -> None:
    print("Preparing Tier 2 (SBOM-Only: Container Digest + Cosign + SBOM, ENFORCE_AIBOM=false)...")
    run_kubectl(["apply", "-f", WEBHOOK_MANIFEST])
    run_kubectl(["set", "env", "deployment/kubevigil-webhook", "ENFORCE_AIBOM=false"])
    run_kubectl(["rollout", "status", "deployment/kubevigil-webhook", "--timeout=90s"])
    execute_100_runs(tier_name="tier2_sbom_only", output_prefix="tier2_sbom_only")


if __name__ == "__main__":
    main()
