#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/pyca/pyopenssl
        git -C pyopenssl checkout -q a378d53ea4aff9e243d56013905a22d395105d24  # seal: pin to the last commit before the 43.0.3 release (2024-10-18); HEAD has moved on 2 years
        cd pyopenssl
        git rev-parse HEAD
        pip install -e ".[test]"
        ;;
    run)
        cd pyopenssl
        pytest tests
        ;;
    *)
        exit 1
        ;;
esac
