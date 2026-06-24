1. Mô tả ý đồ thiết kế quy trình giải mã và kiểm thử lỗi

Mục tiêu của quy trình là xây dựng một thành phần SecurityDecryptor có khả năng giải mã mật khẩu cơ sở dữ liệu được mã hóa AES một cách an toàn trong môi trường Java 17.

Các nguyên tắc thiết kế:

Sử dụng API chuẩn của Java (javax.crypto) để tránh phụ thuộc thư viện bên ngoài.
Tách biệt trách nhiệm:
SecurityDecryptor: thực hiện giải mã.
DecryptionException: ngoại lệ nghiệp vụ bảo mật.
Kiểm tra dữ liệu đầu vào:
encryptedPassword không được null/rỗng.
secretKey không được null/rỗng.
Xử lý các tình huống What-if:
Key sai.
Dữ liệu mã hóa không hợp lệ.
Chuỗi Base64 lỗi.
Ghi log an toàn:
Không log mật khẩu gốc.
Không log secret key.
Chỉ log mã lỗi hoặc nguyên nhân tổng quát.
Viết JUnit 5 test để bao phủ:
Luồng thành công.
Null input.
Empty input.
Sai key.
Dữ liệu mã hóa lỗi.
2. Nội dung Prompt gửi AI
   Writing

Bạn là một Senior Java Security Engineer.

Nhiệm vụ của bạn là thiết kế một module SecurityDecryptor dùng để giải mã mật khẩu cơ sở dữ liệu đã được mã hóa bằng AES.

[Yêu cầu kỹ thuật]

Ngôn ngữ: Java 17
Chỉ sử dụng thư viện bảo mật mặc định của Java:
javax.crypto
javax.crypto.spec
java.util.Base64
Không sử dụng thư viện bên thứ ba.

[Đầu vào]

String encryptedPassword
String secretKey

[Đầu ra]

String password đã được giải mã.

[Tạo các thành phần sau]

SecurityDecryptor
DecryptionException (custom exception)
JUnit 5 Test Class

[Logic xử lý]

Tạo method:

public String decrypt(
String encryptedPassword,
String secretKey
)

Sử dụng AES để giải mã dữ liệu.

[What-if Scenarios]

Phân tích và xử lý các trường hợp sau:

encryptedPassword = null
encryptedPassword = ""
secretKey = null
secretKey = ""
secretKey sai
encryptedPassword không phải Base64 hợp lệ
Dữ liệu AES bị hỏng

[Yêu cầu xử lý lỗi]

Bắt:
BadPaddingException
InvalidKeyException
IllegalArgumentException
GeneralSecurityException
Chuyển đổi thành:
DecryptionException
Không được để lộ:
mật khẩu gốc
secretKey
ciphertext đầy đủ

[Logging]

Sử dụng Lombok @Slf4j.

Ví dụ log hợp lệ:

log.warn("Password decryption failed due to invalid key");

Ví dụ log không hợp lệ:

log.error("Failed password={} key={}", password, key);

[Đầu ra mong muốn]

Giải thích thiết kế.
SecurityDecryptor.java hoàn chỉnh.
DecryptionException.java hoàn chỉnh.
Password encryption helper dùng cho unit test.
JUnit 5 test class đầy đủ.
Giải thích từng test case.
3. Minh chứng thực tế (Log chat mô phỏng kết quả chạy Prompt)

User:

Bạn là một Senior Java Security Engineer. Hãy tạo SecurityDecryptor theo yêu cầu sau...

(dán toàn bộ prompt ở trên)

AI:

Tôi sẽ xây dựng:

SecurityDecryptor
DecryptionException
Encryption helper cho test
JUnit 5 test suite

Các lỗi BadPaddingException, InvalidKeyException và dữ liệu đầu vào không hợp lệ sẽ được chuyển đổi thành DecryptionException.

Log sẽ không chứa password hoặc secret key.

AI - Phân tích What-if

Trường hợp 1:

encryptedPassword = null

Kết quả:

DecryptionException:
Encrypted password must not be null or empty

Trường hợp 2:

secretKey = null

Kết quả:

DecryptionException:
Secret key must not be null or empty

Trường hợp 3:

secretKey sai

AES không thể giải mã dữ liệu.

JVM phát sinh:

BadPaddingException

Hệ thống ghi:

WARN Password decryption failed due to invalid key

Sau đó ném:

DecryptionException

Trường hợp 4:

Cipher text hỏng

JVM phát sinh:

IllegalArgumentException

hoặc

GeneralSecurityException

Sau đó được chuyển thành:

DecryptionException
4. Mã nguồn Java hoàn chỉnh
   DecryptionException.java
   public class DecryptionException extends Exception {

   public DecryptionException(String message) {
   super(message);
   }

   public DecryptionException(
   String message,
   Throwable cause
   ) {
   super(message, cause);
   }
   }
   SecurityDecryptor.java
   import lombok.extern.slf4j.Slf4j;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.util.Base64;

@Slf4j
public class SecurityDecryptor {

    private static final String AES = "AES";

    public String decrypt(
            String encryptedPassword,
            String secretKey
    ) throws DecryptionException {

        if (encryptedPassword == null
                || encryptedPassword.isBlank()) {

            throw new DecryptionException(
                    "Encrypted password must not be null or empty"
            );
        }

        if (secretKey == null
                || secretKey.isBlank()) {

            throw new DecryptionException(
                    "Secret key must not be null or empty"
            );
        }

        try {

            SecretKeySpec key =
                    new SecretKeySpec(
                            secretKey.getBytes(),
                            AES
                    );

            Cipher cipher =
                    Cipher.getInstance(AES);

            cipher.init(
                    Cipher.DECRYPT_MODE,
                    key
            );

            byte[] decoded =
                    Base64.getDecoder()
                            .decode(encryptedPassword);

            byte[] plainText =
                    cipher.doFinal(decoded);

            return new String(plainText);

        } catch (BadPaddingException ex) {

            log.warn(
                    "Password decryption failed due to invalid key"
            );

            throw new DecryptionException(
                    "Invalid decryption key",
                    ex
            );

        } catch (InvalidKeyException ex) {

            log.warn(
                    "Invalid AES key supplied"
            );

            throw new DecryptionException(
                    "Invalid key",
                    ex
            );

        } catch (IllegalArgumentException ex) {

            log.warn(
                    "Encrypted password is not valid Base64"
            );

            throw new DecryptionException(
                    "Invalid encrypted data",
                    ex
            );

        } catch (GeneralSecurityException ex) {

            log.error(
                    "Unexpected cryptographic failure"
            );

            throw new DecryptionException(
                    "Decryption failed",
                    ex
            );
        }
    }
}
EncryptionHelper.java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

public class EncryptionHelper {

    private static final String AES = "AES";

    public static String encrypt(
            String value,
            String key
    ) throws Exception {

        SecretKeySpec secretKey =
                new SecretKeySpec(
                        key.getBytes(),
                        AES
                );

        Cipher cipher =
                Cipher.getInstance(AES);

        cipher.init(
                Cipher.ENCRYPT_MODE,
                secretKey
        );

        byte[] encrypted =
                cipher.doFinal(
                        value.getBytes()
                );

        return Base64.getEncoder()
                .encodeToString(encrypted);
    }
}
SecurityDecryptorTest.java
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {

    private final SecurityDecryptor decryptor =
            new SecurityDecryptor();

    private static final String KEY =
            "1234567890123456";

    @Test
    void shouldDecryptSuccessfully()
            throws Exception {

        String encrypted =
                EncryptionHelper.encrypt(
                        "dbPassword123",
                        KEY
                );

        String result =
                decryptor.decrypt(
                        encrypted,
                        KEY
                );

        assertEquals(
                "dbPassword123",
                result
        );
    }

    @Test
    void shouldThrowWhenEncryptedPasswordIsNull() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        null,
                        KEY
                )
        );
    }

    @Test
    void shouldThrowWhenKeyIsNull() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "abc",
                        null
                )
        );
    }

    @Test
    void shouldThrowWhenBase64IsInvalid() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "###INVALID###",
                        KEY
                )
        );
    }

    @Test
    void shouldThrowWhenWrongKeyUsed()
            throws Exception {

        String encrypted =
                EncryptionHelper.encrypt(
                        "dbPassword123",
                        KEY
                );

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        encrypted,
                        "6543210987654321"
                )
        );
    }
}