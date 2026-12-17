package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class Tokens {
    public byte[] hash(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public Cipher legacy() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding");
    }

    public KeyPairGenerator keys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator;
    }
}
