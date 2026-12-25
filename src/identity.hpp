// The device identity (SDD-21 FR02): an EC P-256 key made on the board and
// never sent anywhere, a CSR with CN = device id, and the certificate the
// common server signs for it.

#pragma once

#include <string>

namespace esca::cloud {

/// Writes a new P-256 key (PKCS#8 PEM) to `path` with mode 0600, atomically.
void generateKey(const std::string &path);
/// A PEM CSR for CN = `commonName`, signed with the key at `keyPath`.
std::string makeCsr(const std::string &keyPath, const std::string &commonName);
/// CN of a PEM certificate; empty if it cannot be read.
std::string certificateCommonName(const std::string &pem);
/// Whether the certificate at `certPath` belongs to the key at `keyPath`.
bool certificateMatchesKey(const std::string &certPath, const std::string &keyPath);
/// SHA-256 of a file, lower-case hex.
std::string sha256File(const std::string &path);
/// Verifies an ECDSA/SHA-256 signature (DER, base64) of a file with a PEM public key.
bool verifySignature(const std::string &path, const std::string &signatureB64, const std::string &publicKeyPem);

std::string readFile(const std::string &path);
/// Writes atomically with the given mode.
void writeFile(const std::string &path, const std::string &data, unsigned mode = 0644);

} // namespace esca::cloud
