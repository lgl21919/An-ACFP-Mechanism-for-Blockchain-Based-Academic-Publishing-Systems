#!/bin/bash

# Academic Publishing Caliper performance test runner script
# Based on the encryption_chain.go workflow

echo "=== Academic Publishing Caliper Performance Test ==="
echo ""
npx caliper launch manager --caliper-workspace ./ --caliper-networkconfig networks/networkConfig.yaml --caliper-benchconfig benchmarks/myAPBenchmark.yaml --caliper-flow-only-test
