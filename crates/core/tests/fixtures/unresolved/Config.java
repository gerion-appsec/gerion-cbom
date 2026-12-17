import java.util.Map;
import javax.crypto.Cipher;

class Config {
    Cipher configured(Map<String, String> cfg) throws Exception {
        return Cipher.getInstance(cfg.get("cipher"));
    }

    Cipher literal() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
