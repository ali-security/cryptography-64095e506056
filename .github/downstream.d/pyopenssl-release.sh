#!/bin/bash -ex

case "${1}" in
    install)
        VERSION=24.2.1  # seal: latest pyOpenSSL release as of the 43.0.3 release (2024-10-18); was: $(curl https://pypi.org/pypi/pyOpenSSL/json | jq -r .info.version)
        git clone https://github.com/pyca/pyopenssl
        cd pyopenssl
        git checkout "$VERSION"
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
