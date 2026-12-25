#include "identity.hpp"

#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <memory>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "tls.hpp"

namespace esca::cloud {

namespace {
struct Free {
    void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
    void operator()(X509_REQ *p) const { X509_REQ_free(p); }
    void operator()(X509 *p) const { X509_free(p); }
    void operator()(BIO *p) const { BIO_free_all(p); }
    void operator()(EVP_MD_CTX *p) const { EVP_MD_CTX_free(p); }
};
template <typename T> using Ptr = std::unique_ptr<T, Free>;

Ptr<EVP_PKEY> loadKey(const std::string &path)
{
    FILE *f = std::fopen(path.c_str(), "r");
    if (!f)
        throw std::runtime_error("cannot read the device key");
    EVP_PKEY *k = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    std::fclose(f);
    if (!k)
        throw std::runtime_error("the device key is unreadable: " + sslErrors());
    return Ptr<EVP_PKEY>(k);
}

Ptr<X509> loadCert(const std::string &pem)
{
    Ptr<BIO> b(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    return Ptr<X509>(PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr));
}
} // namespace

std::string readFile(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot read " + path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void writeFile(const std::string &path, const std::string &data, unsigned mode)
{
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        throw std::runtime_error("cannot write " + tmp);
    fchmod(fd, mode);
    const bool ok = ::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()) && ::fsync(fd) == 0;
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0)
        throw std::runtime_error("cannot write " + path);
}

void generateKey(const std::string &path)
{
    Ptr<EVP_PKEY> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    if (!key)
        throw std::runtime_error("cannot make a key: " + sslErrors());
    Ptr<BIO> b(BIO_new(BIO_s_mem()));
    if (PEM_write_bio_PrivateKey(b.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        throw std::runtime_error(sslErrors());
    char *data;
    const long n = BIO_get_mem_data(b.get(), &data);
    writeFile(path, std::string(data, static_cast<std::size_t>(n)), 0600);
}

std::string makeCsr(const std::string &keyPath, const std::string &commonName)
{
    const auto key = loadKey(keyPath);
    Ptr<X509_REQ> req(X509_REQ_new());
    X509_NAME *name = X509_REQ_get_subject_name(req.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char *>(commonName.c_str()), -1, -1, 0);
    X509_REQ_set_pubkey(req.get(), key.get());
    if (X509_REQ_sign(req.get(), key.get(), EVP_sha256()) <= 0)
        throw std::runtime_error("cannot sign the CSR: " + sslErrors());
    Ptr<BIO> b(BIO_new(BIO_s_mem()));
    PEM_write_bio_X509_REQ(b.get(), req.get());
    char *data;
    const long n = BIO_get_mem_data(b.get(), &data);
    return std::string(data, static_cast<std::size_t>(n));
}

std::string certificateCommonName(const std::string &pem)
{
    const auto cert = loadCert(pem);
    if (!cert)
        return {};
    char cn[256] = {};
    X509_NAME_get_text_by_NID(X509_get_subject_name(cert.get()), NID_commonName, cn, sizeof cn);
    return cn;
}

bool certificateMatchesKey(const std::string &certPath, const std::string &keyPath)
{
    try {
        const auto cert = loadCert(readFile(certPath));
        const auto key = loadKey(keyPath);
        return cert && X509_check_private_key(cert.get(), key.get()) == 1;
    } catch (const std::exception &) {
        return false;
    }
}

std::string sha256File(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot read " + path);
    Ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr);
    std::vector<char> buf(65536);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(in.gcount()));
    }
    unsigned char md[32];
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), md, &len);
    static const char *hex = "0123456789abcdef";
    std::string out;
    for (unsigned i = 0; i < len; ++i) {
        out += hex[md[i] >> 4];
        out += hex[md[i] & 15];
    }
    return out;
}

bool verifySignature(const std::string &path, const std::string &signatureB64, const std::string &publicKeyPem)
{
    Ptr<BIO> kb(BIO_new_mem_buf(publicKeyPem.data(), static_cast<int>(publicKeyPem.size())));
    Ptr<EVP_PKEY> pub(PEM_read_bio_PUBKEY(kb.get(), nullptr, nullptr, nullptr));
    if (!pub)
        return false;
    std::vector<unsigned char> sig(signatureB64.size());
    const int n = EVP_DecodeBlock(sig.data(), reinterpret_cast<const unsigned char *>(signatureB64.data()),
                                  static_cast<int>(signatureB64.size()));
    if (n <= 0)
        return false;
    // EVP_DecodeBlock counts the padding as zero bytes; DER tells the length.
    std::size_t len = static_cast<std::size_t>(n);
    if (len >= 2 && sig[0] == 0x30)
        len = std::min<std::size_t>(len, std::size_t(sig[1]) + 2);
    const std::string data = readFile(path);
    Ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new());
    return EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pub.get()) == 1 &&
           EVP_DigestVerify(ctx.get(), sig.data(), len, reinterpret_cast<const unsigned char *>(data.data()), data.size()) == 1;
}

} // namespace esca::cloud
