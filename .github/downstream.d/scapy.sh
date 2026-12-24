#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/secdev/scapy
        git -C scapy checkout -q 28287eb5c74cd31959660f9df827dc2c8072236a  # seal: pin to the last commit before the 43.0.3 release (2024-10-18); HEAD has moved on 2 years
        cd scapy
        git rev-parse HEAD
        pip install tox
        ;;
    run)
        cd scapy
        # this tox case uses sitepackages=true to use local cryptography
        tox -qe cryptography
        ;;
    *)
        exit 1
        ;;
esac
