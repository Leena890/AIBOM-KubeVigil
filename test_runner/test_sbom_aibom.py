from test_runner.workloads import WEBHOOK_MANIFEST, execute_100_runs, run_kubectl


def main() -> None:
    print("Preparing Tier 3 (Full KubeVigil: Container SBOM + AI Model/Dataset AIBOM, ENFORCE_AIBOM=true)...")
    run_kubectl(["apply", "-f", WEBHOOK_MANIFEST])
    run_kubectl(["set", "env", "deployment/kubevigil-webhook", "ENFORCE_AIBOM=true"])
    run_kubectl(["rollout", "status", "deployment/kubevigil-webhook", "--timeout=90s"])
    execute_100_runs(tier_name="tier3_full_kubevigil", output_prefix="tier3_full_kubevigil")


if __name__ == "__main__":
    main()