# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

import datetime
import os
import typing
from functools import lru_cache
from ipaddress import IPv4Address

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.general_name import DNSName, IPAddress
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import (
    PolicyBuilder,
    Store,
    VerificationError,
)
from tests.x509.test_x509 import _load_cert


@lru_cache(maxsize=1)
def dummy_store() -> Store:
    cert = _load_cert(
        os.path.join("x509", "cryptography.io.pem"),
        x509.load_pem_x509_certificate,
    )
    return Store([cert])


class TestPolicyBuilder:
    def test_time_already_set(self):
        with pytest.raises(ValueError):
            PolicyBuilder().time(datetime.datetime.now()).time(
                datetime.datetime.now()
            )

    def test_store_already_set(self):
        with pytest.raises(ValueError):
            PolicyBuilder().store(dummy_store()).store(dummy_store())

    def test_max_chain_depth_already_set(self):
        with pytest.raises(ValueError):
            PolicyBuilder().max_chain_depth(8).max_chain_depth(9)

    def test_ipaddress_subject(self):
        policy = (
            PolicyBuilder()
            .store(dummy_store())
            .build_server_verifier(IPAddress(IPv4Address("0.0.0.0")))
        )
        assert policy.subject == IPAddress(IPv4Address("0.0.0.0"))

    def test_dnsname_subject(self):
        policy = (
            PolicyBuilder()
            .store(dummy_store())
            .build_server_verifier(DNSName("cryptography.io"))
        )
        assert policy.subject == DNSName("cryptography.io")

    def test_subject_bad_types(self):
        # Subject must be a supported GeneralName type
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                "cryptography.io"  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                "0.0.0.0"  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                IPv4Address("0.0.0.0")  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(None)  # type: ignore[arg-type]

    def test_builder_pattern(self):
        now = datetime.datetime.now().replace(microsecond=0)
        store = dummy_store()
        max_chain_depth = 16

        builder = PolicyBuilder()
        builder = builder.time(now)
        builder = builder.store(store)
        builder = builder.max_chain_depth(max_chain_depth)

        verifier = builder.build_server_verifier(DNSName("cryptography.io"))
        assert verifier.subject == DNSName("cryptography.io")
        assert verifier.validation_time == now
        assert verifier.store == store
        assert verifier.max_chain_depth == max_chain_depth

    def test_build_server_verifier_missing_store(self):
        with pytest.raises(
            ValueError, match="A server verifier must have a trust store"
        ):
            PolicyBuilder().build_server_verifier(DNSName("cryptography.io"))


class TestStore:
    def test_store_rejects_empty_list(self):
        with pytest.raises(ValueError):
            Store([])

    def test_store_rejects_non_certificates(self):
        with pytest.raises(TypeError):
            Store(["not a cert"])  # type: ignore[list-item]


class TestClientVerifier:
    def test_build_client_verifier_missing_store(self):
        with pytest.raises(
            ValueError, match="A client verifier must have a trust store"
        ):
            PolicyBuilder().build_client_verifier()

    def test_verify(self):
        # expires 2018-11-16 01:15:03 UTC
        leaf = _load_cert(
            os.path.join("x509", "cryptography.io.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        validation_time = datetime.datetime.fromisoformat(
            "2018-11-16T00:00:00+00:00"
        )
        builder = PolicyBuilder().store(store)
        builder = builder.time(validation_time).max_chain_depth(16)
        verifier = builder.build_client_verifier()

        assert verifier.validation_time == validation_time.replace(tzinfo=None)
        assert verifier.max_chain_depth == 16
        assert verifier.store is store

        verified_client = verifier.verify(leaf, [])
        assert verified_client.chain == [leaf]

        assert x509.DNSName("www.cryptography.io") in verified_client.subjects
        assert x509.DNSName("cryptography.io") in verified_client.subjects
        assert len(verified_client.subjects) == 2

    def test_verify_fails_renders_oid(self):
        leaf = _load_cert(
            os.path.join("x509", "custom", "ekucrit-testuser-cert.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        validation_time = datetime.datetime.fromisoformat(
            "2024-06-26T00:00:00+00:00"
        )

        builder = PolicyBuilder().store(store)
        builder = builder.time(validation_time)
        verifier = builder.build_client_verifier()

        pattern = (
            r"invalid extension: 2\.5\.29\.37: "
            r"Certificate extension has incorrect criticality"
        )
        with pytest.raises(
            VerificationError,
            match=pattern,
        ):
            verifier.verify(leaf, [])


class TestServerVerifier:
    @pytest.mark.parametrize(
        ("validation_time", "valid"),
        [
            # 03:15:02 UTC+2, or 1 second before expiry in UTC
            ("2018-11-16T03:15:02+02:00", True),
            # 00:15:04 UTC-1, or 1 second after expiry in UTC
            ("2018-11-16T00:15:04-01:00", False),
        ],
    )
    def test_verify_tz_aware(self, validation_time, valid):
        # expires 2018-11-16 01:15:03 UTC
        leaf = _load_cert(
            os.path.join("x509", "cryptography.io.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        builder = PolicyBuilder().store(store)
        builder = builder.time(
            datetime.datetime.fromisoformat(validation_time)
        )
        verifier = builder.build_server_verifier(DNSName("cryptography.io"))

        if valid:
            assert verifier.verify(leaf, []) == [leaf]
        else:
            with pytest.raises(
                x509.verification.VerificationError,
                match="cert is not valid at validation time",
            ):
                verifier.verify(leaf, [])


class TestPathologicalChains:
    """
    Path construction is bounded by a signature verification budget, so
    that adversarial (colliding) intermediate sets cannot force an
    unbounded number of signature verifications.

    These mirror x509-limbo's `pathological::pathological-chain-*`
    testcases, which in turn mirror Go's `TestPathologicalChains`.
    """

    VALIDATION_TIME = datetime.datetime(2024, 1, 1)
    BUDGET_EXHAUSTED = "Exceeded maximum signature check limit"

    @staticmethod
    def _name(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    @staticmethod
    def _ca(
        subject: x509.Name,
        issuer: x509.Name,
        key: ec.EllipticCurvePrivateKey,
        signing_key: ec.EllipticCurvePrivateKey,
        ski: bool = False,
        aki_key: typing.Optional[ec.EllipticCurvePrivateKey] = None,
    ) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder()
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1))
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        if ski:
            builder = builder.add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
        if aki_key is not None:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    aki_key.public_key()
                ),
                critical=False,
            )
        return builder.sign(signing_key, hashes.SHA256())

    @classmethod
    def _leaf(
        cls, issuer: x509.Name, issuer_key: ec.EllipticCurvePrivateKey
    ) -> x509.Certificate:
        key = ec.generate_private_key(ec.SECP256R1())
        return (
            x509.CertificateBuilder()
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1))
            .subject_name(cls._name("example.com"))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.SubjectAlternativeName([DNSName("example.com")]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    issuer_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(issuer_key, hashes.SHA256())
        )

    @classmethod
    def _root(cls) -> typing.Tuple[x509.Certificate, x509.Name, typing.Any]:
        key = ec.generate_private_key(ec.SECP256R1())
        name = cls._name("Pathological Trust Anchor")
        return cls._ca(name, name, key, key, ski=True), name, key

    @classmethod
    def _verifier(cls, root: x509.Certificate):
        return (
            PolicyBuilder()
            .store(Store([root]))
            .time(cls.VALIDATION_TIME)
            .build_server_verifier(DNSName("example.com"))
        )

    @classmethod
    def _unrooted_intermediate_chain(
        cls, same_subject: bool, same_key: bool, count: int = 100
    ) -> typing.Tuple[
        x509.Certificate, typing.List[x509.Certificate], x509.Certificate
    ]:
        """
        Builds a `count`-long chain of intermediate CAs, where each
        intermediate is signed by the previous one (the first being
        self-signed), and a leaf signed by the final intermediate. None of
        the intermediates chain up to the (unrelated) trust anchor, and no
        AKI/SKI is present on them, so path building must disambiguate
        candidate parents by name (and signature) alone.
        """
        shared_key = ec.generate_private_key(ec.SECP256R1())
        intermediates = []
        parent = None
        for i in range(count):
            cn = "Pathological CA" if same_subject else f"Pathological CA #{i}"
            subject = cls._name(cn)
            key = (
                shared_key
                if same_key
                else ec.generate_private_key(ec.SECP256R1())
            )
            # The first intermediate is self-signed.
            issuer_name, issuer_key = (
                parent if parent is not None else (subject, key)
            )
            intermediates.append(
                cls._ca(subject, issuer_name, key, issuer_key)
            )
            parent = (subject, key)

        assert parent is not None
        leaf = cls._leaf(*parent)
        root, _, _ = cls._root()
        return leaf, intermediates, root

    def test_pathological_chain_distinct_subject_distinct_key(self):
        leaf, intermediates, root = self._unrooted_intermediate_chain(
            same_subject=False, same_key=False
        )
        with pytest.raises(VerificationError):
            self._verifier(root).verify(leaf, intermediates)

    def test_pathological_chain_distinct_subject_same_key(self):
        leaf, intermediates, root = self._unrooted_intermediate_chain(
            same_subject=False, same_key=True
        )
        with pytest.raises(VerificationError):
            self._verifier(root).verify(leaf, intermediates)

    def test_pathological_chain_same_subject_distinct_key(self):
        # Every intermediate is a candidate issuer for every other one, so
        # each path building step costs up to 100 signature verifications.
        leaf, intermediates, root = self._unrooted_intermediate_chain(
            same_subject=True, same_key=False
        )
        with pytest.raises(VerificationError, match=self.BUDGET_EXHAUSTED):
            self._verifier(root).verify(leaf, intermediates)

    def test_pathological_chain_same_subject_same_key(self):
        # Every intermediate appears to have signed every other one, so an
        # unbounded search explores ~100^max_depth candidate paths.
        leaf, intermediates, root = self._unrooted_intermediate_chain(
            same_subject=True, same_key=True
        )
        with pytest.raises(VerificationError, match=self.BUDGET_EXHAUSTED):
            self._verifier(root).verify(leaf, intermediates)

    def test_signature_budget_prefers_aki_ski_match(self):
        # Many decoy intermediates collide on the real intermediate's
        # subject. Because candidate issuers are ordered by AKI/SKI match,
        # the real intermediate is tried first and the decoys don't
        # exhaust the signature budget.
        root, root_name, root_key = self._root()

        colliding_name = self._name("Colliding CA")
        ica_key = ec.generate_private_key(ec.SECP256R1())
        ica = self._ca(
            colliding_name,
            root_name,
            ica_key,
            root_key,
            ski=True,
            aki_key=root_key,
        )

        decoys = []
        for _ in range(150):
            decoy_key = ec.generate_private_key(ec.SECP256R1())
            decoys.append(
                self._ca(
                    colliding_name,
                    colliding_name,
                    decoy_key,
                    decoy_key,
                    ski=True,
                )
            )

        leaf = self._leaf(colliding_name, ica_key)
        chain = self._verifier(root).verify(leaf, [*decoys, ica])
        assert chain == [leaf, ica, root]
