#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/certbot/josepy
        git -C josepy checkout -q ed9901f93af4e634cd3a5e44296b12dbd654a3dc  # seal: pin to the last commit before the 43.0.3 release (2024-10-18); HEAD has moved on 2 years
        cd josepy
        git rev-parse HEAD
        curl -sSL https://install.python-poetry.org | POETRY_VERSION=1.8.4 python3 -  # seal: installer defaults to the 2026 Poetry (no `export` built in); 1.8.4 was current at the 43.0.3 release
        "${HOME}/.local/bin/poetry" export -f constraints.txt --dev --without-hashes -o constraints.txt
        pip install -e . pytest -c constraints.txt
        ;;
    run)
        cd josepy
        pytest tests
        ;;
    *)
        exit 1
        ;;
esac
