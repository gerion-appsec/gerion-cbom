package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class Tokens {
    public byte[] hash(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public Cipher modern() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public KeyPairGenerator keys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator;
    }

    public KeyPairGenerator kem() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM-768");
    }
}
