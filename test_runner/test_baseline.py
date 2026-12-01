from test_runner.workloads import WEBHOOK_MANIFEST, execute_100_runs, run_kubectl


def main() -> None:
    print("Preparing Tier 1 (Baseline: Native Kubernetes without KubeVigil webhook)...")
    run_kubectl(["delete", "-f", WEBHOOK_MANIFEST, "--ignore-not-found=true"])
    execute_100_runs(tier_name="tier1_baseline", output_prefix="tier1_baseline")


if __name__ == "__main__":
    main()