This is the bcrypt_pbkdf implementation from golang.org/x/crypto v0.59.0,
ssh/internal/bcrypt_pbkdf/bcrypt_pbkdf.go, retained under the upstream BSD
license (see LICENSE). Only the SPDX header was added. It is included
because the upstream SSH package does not expose bcrypt_pbkdf publicly and
the composite SSH key container requires OpenSSH-compatible encryption.
