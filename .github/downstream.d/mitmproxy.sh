#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/mitmproxy/mitmproxy
        git -C mitmproxy checkout -q 8ef97b1f6786cde5b79789d0ef903c47d4951eb3  # seal: pin to the last commit before the 43.0.3 release (2024-10-18); HEAD has moved on 2 years
        cd mitmproxy
        git rev-parse HEAD
        pip install -e ".[dev]"
        ;;
    run)
        cd mitmproxy
        pytest test
        ;;
    *)
        exit 1
        ;;
esac
