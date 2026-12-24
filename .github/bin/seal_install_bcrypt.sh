#!/bin/sh
# seal: install bcrypt into every nox session venv. Only the tests-ssh session
# installs the `ssh` extra, so every other leg skipped the bcrypt-backed
# test_ssh.py tests ("Requires bcrypt module"); installing it lets them run.
set -eux
for py in .nox/*/bin/python .nox/*/Scripts/python.exe; do
    [ -e "$py" ] || continue
    if "$py" -m pip --version >/dev/null 2>&1; then
        "$py" -m pip install bcrypt
    elif command -v uv >/dev/null 2>&1; then
        uv pip install --python "$py" bcrypt
    else
        "${SEAL_PYTHON:-python3}" -m uv pip install --python "$py" bcrypt
    fi
    "$py" -c "import bcrypt; print('bcrypt', bcrypt.__version__)"
done
