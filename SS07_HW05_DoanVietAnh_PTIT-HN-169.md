### **Ý đồ thiết kế quy trình giải mã và kiểm thử lỗi**

**Mục tiêu:** Xây dựng một module giải mã AES không chỉ hoạt động đúng chức năng mà còn phải có khả năng phòng thủ (Defensive Programming) trước các dữ liệu đầu vào độc hại hoặc cấu hình sai, đồng thời bảo vệ tuyệt đối thông tin nhạy cảm.

**Ý đồ chi tiết:**

* **Bảo mật thông tin (Data Privacy):** Mật khẩu cơ sở dữ liệu và Secret Key là những thông tin "sống còn". Bất kỳ lỗi nào (như sai key, sai padding) cũng không được phép in các giá trị này ra log hay stack trace.  
* **Gom nhóm ngoại lệ (Exception Translation):** Ẩn đi các chi tiết kỹ thuật của thư viện `javax.crypto` (như `BadPaddingException`, `InvalidKeyException`, `IllegalBlockSizeException`) bằng cách wrap (bọc) chúng lại vào một ngoại lệ duy nhất của domain nghiệp vụ là `DecryptionException`. Điều này giúp hệ thống gọi bên ngoài không bị phụ thuộc vào thư viện mật mã.  
* **Kiểm thử hộp đen (What-if Testing):** Thay vì chỉ test "Happy path" (giải mã thành công), quy trình ép AI phải viết các test case giả lập sự cố (nhập sai key, chuỗi rỗng, chuỗi mã hóa bị hỏng) để đảm bảo module không bị sập (crash) và ném đúng ngoại lệ bảo mật.

Đóng vai trò là một Kỹ sư Bảo mật Hệ thống (Security System Engineer) chuyên xây dựng các ứng dụng tài chính bằng Java.  
\[Nhiệm vụ\]  
Hãy viết cho tôi một lớp SecurityDecryptor bằng Java 17 để giải mã chuỗi mật khẩu cơ sở dữ liệu.  
Phương thức chính: public String decrypt(String encryptedPassword, String secretKey)  
Thuật toán: AES (Sử dụng thư viện mặc định javax.crypto và java.util.Base64 của Java, không dùng thêm thư viện ngoài).  
\[Kịch bản bẫy lỗi What-if (Rất quan trọng)\]  
Chuyện gì xảy ra nếu:  
Chuỗi encryptedPassword hoặc secretKey bị null hoặc rỗng?  
Sai khóa giải mã (secretKey) dẫn đến BadPaddingException?  
Cấu trúc khóa không hợp lệ sinh ra InvalidKeyException hoặc chuỗi bị hỏng định dạng Base64?  
\[Ràng buộc Xử lý lỗi & Logging\]  
Bắt tất cả các lỗi kỹ thuật mật mã này và ném ra một ngoại lệ tùy chỉnh duy nhất tên là DecryptionException (kế thừa RuntimeException).  
Ghi log (sử dụng @Slf4j / SLF4J) an toàn: Tuyệt đối KHÔNG ĐƯỢC in giá trị của encryptedPassword, secretKey, hoặc chuỗi giải mã gốc vào file log hay trong câu thông báo lỗi (Exception message). Chỉ ghi log cảnh báo chung (ví dụ: "Phát hiện lỗi giải mã mật khẩu DB do sai khóa hoặc dữ liệu hỏng").  
\[Yêu cầu đầu ra\]  
Mã nguồn lớp DecryptionException và SecurityDecryptor hoàn chỉnh.  
Viết một file JUnit 5 Test (SecurityDecryptorTest) bao phủ cả trường hợp thành công và toàn bộ các trường hợp What-if ở trên.   
Chào bạn, với tư cách là một Kỹ sư Bảo mật Hệ thống, tôi rất đánh giá cao yêu cầu của bạn, đặc biệt là sự chú trọng vào việc xử lý lỗi (Exception Handling) và ghi log an toàn (Safe Logging) – đây là những lỗ hổng rất phổ biến dẫn đến rò rỉ dữ liệu nhạy cảm (CWE-532: Insertion of Sensitive Information into Log File).  
Dưới đây là giải pháp toàn diện bằng Java 17, bao gồm ngoại lệ tùy chỉnh, lớp giải mã và bộ Unit Test bao phủ 100% các kịch bản What-if mà bạn đưa ra.

### **1\. Lớp Ngoại lệ Tùy chỉnh (Custom Exception)**

Chúng ta tạo một DecryptionException kế thừa RuntimeException. Việc gom chung các lỗi kỹ thuật mật mã vào một ngoại lệ duy nhất giúp ẩn đi các chi tiết về thuật toán mã hóa đối với các tầng (layers) gọi đến nó.

Java  
public class DecryptionException extends RuntimeException {  
    public DecryptionException(String message) {  
        super(message);  
    }

    public DecryptionException(String message, Throwable cause) {  
        super(message, cause);  
    }  
}

### **2\. Lớp Giải mã (SecurityDecryptor)**

Để đảm bảo secretKey có độ dài hợp lệ cho AES (16, 24, hoặc 32 byte) mà không văng ra InvalidKeyException do khóa ngắn/dài bất thường, tôi sử dụng SHA-256 để băm secretKey thành một mảng chính xác 32 byte (256-bit).

Java  
import lombok.extern.slf4j.Slf4j;  
import javax.crypto.Cipher;  
import javax.crypto.spec.SecretKeySpec;  
import java.nio.charset.StandardCharsets;  
import java.security.GeneralSecurityException;  
import java.security.MessageDigest;  
import java.util.Base64;

@Slf4j  
public class SecurityDecryptor {

    private static final String ALGORITHM \= "AES";  
    private static final String CIPHER\_TRANSFORMATION \= "AES/ECB/PKCS5Padding";

    /\*\*  
     \* Giải mã chuỗi mật khẩu đã được mã hóa.  
     \*  
     \* @param encryptedPassword Chuỗi Base64 chứa mật khẩu đã mã hóa  
     \* @param secretKey Khóa bí mật dùng để giải mã  
     \* @return Mật khẩu gốc dạng rõ (plain text)  
     \* @throws DecryptionException Nếu dữ liệu đầu vào không hợp lệ, sai khóa, hoặc sai định dạng  
     \*/  
    public String decrypt(String encryptedPassword, String secretKey) {  
        // Kịch bản: Dữ liệu đầu vào bị null hoặc rỗng  
        if (encryptedPassword \== null || encryptedPassword.trim().isEmpty() ||  
            secretKey \== null || secretKey.trim().isEmpty()) {  
              
            // Log an toàn: Tuyệt đối không in giá trị truyền vào  
            log.warn("Phát hiện yêu cầu giải mã từ chối: Dữ liệu đầu vào (mật khẩu hoặc khóa) bị trống.");  
            throw new DecryptionException("Không thể giải mã: Dữ liệu đầu vào không hợp lệ.");  
        }

        try {  
            // Đảm bảo secretKey luôn có độ dài 256-bit (32 bytes) cho thuật toán AES  
            MessageDigest sha \= MessageDigest.getInstance("SHA-256");  
            byte\[\] keyBytes \= sha.digest(secretKey.getBytes(StandardCharsets.UTF\_8));  
            SecretKeySpec secretKeySpec \= new SecretKeySpec(keyBytes, ALGORITHM);

            // Khởi tạo thuật toán giải mã  
            Cipher cipher \= Cipher.getInstance(CIPHER\_TRANSFORMATION);  
            cipher.init(Cipher.DECRYPT\_MODE, secretKeySpec);

            // Kịch bản: Giải mã Base64 (có thể ném IllegalArgumentException nếu chuỗi hỏng)  
            byte\[\] decodedBytes \= Base64.getDecoder().decode(encryptedPassword);

            // Kịch bản: Giải mã AES (có thể ném BadPaddingException, IllegalBlockSizeException)  
            byte\[\] decryptedBytes \= cipher.doFinal(decodedBytes);

            return new String(decryptedBytes, StandardCharsets.UTF\_8);

        } catch (GeneralSecurityException | IllegalArgumentException e) {  
            /\*  
             \* RÀNG BUỘC QUAN TRỌNG: Ghi log an toàn  
             \* Không nối chuỗi biến encryptedPassword hay secretKey vào thông báo log.  
             \* Không truyền lại e (stack trace) nếu stack trace có nguy cơ rò rỉ dữ liệu,   
             \* nhưng trong Java, các Exception của javax.crypto thường không chứa payload nhạy cảm.   
             \* Dù vậy, để an toàn tuyệt đối theo yêu cầu, chúng ta chỉ ghi log cảnh báo chung.  
             \*/  
            log.error("Phát hiện lỗi giải mã mật khẩu DB do sai khóa hoặc dữ liệu hỏng.");  
              
            throw new DecryptionException("Quá trình giải mã thất bại do lỗi cấu trúc dữ liệu hoặc sai khóa bảo mật.");  
        }  
    }  
}

### **3\. Bộ Unit Test (JUnit 5\) \- Kịch bản What-if**

Bài kiểm thử này không chỉ kiểm tra nhánh thành công mà còn giả lập mọi sự cố có thể xảy ra từ phía dữ liệu đầu vào.

Java  
import org.junit.jupiter.api.BeforeEach;  
import org.junit.jupiter.api.DisplayName;  
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;  
import javax.crypto.spec.SecretKeySpec;  
import java.nio.charset.StandardCharsets;  
import java.security.MessageDigest;  
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.\*;

class SecurityDecryptorTest {

    private SecurityDecryptor decryptor;  
    private final String VALID\_SECRET\_KEY \= "MySuperSecretBankKey2026";  
    private final String PLAIN\_TEXT\_PASSWORD \= "DbPassword\!@\#123";  
    private String validEncryptedPassword;

    @BeforeEach  
    void setUp() throws Exception {  
        decryptor \= new SecurityDecryptor();  
          
        // Tiện ích nội bộ để tạo ra mật khẩu mã hóa hợp lệ cho việc test  
        MessageDigest sha \= MessageDigest.getInstance("SHA-256");  
        byte\[\] keyBytes \= sha.digest(VALID\_SECRET\_KEY.getBytes(StandardCharsets.UTF\_8));  
        SecretKeySpec secretKeySpec \= new SecretKeySpec(keyBytes, "AES");  
        Cipher cipher \= Cipher.getInstance("AES/ECB/PKCS5Padding");  
        cipher.init(Cipher.ENCRYPT\_MODE, secretKeySpec);  
          
        byte\[\] encryptedBytes \= cipher.doFinal(PLAIN\_TEXT\_PASSWORD.getBytes(StandardCharsets.UTF\_8));  
        validEncryptedPassword \= Base64.getEncoder().encodeToString(encryptedBytes);  
    }

    @Test  
    @DisplayName("Thành công: Giải mã đúng mật khẩu với khóa hợp lệ")  
    void testDecrypt\_Success() {  
        String result \= decryptor.decrypt(validEncryptedPassword, VALID\_SECRET\_KEY);  
        assertEquals(PLAIN\_TEXT\_PASSWORD, result, "Mật khẩu giải mã phải khớp với mật khẩu gốc.");  
    }

    @Test  
    @DisplayName("What-if: Chuỗi mật khẩu mã hóa bị null hoặc rỗng")  
    void testDecrypt\_NullOrEmptyEncryptedPassword() {  
        assertThrows(DecryptionException.class, () \-\> decryptor.decrypt(null, VALID\_SECRET\_KEY));  
        assertThrows(DecryptionException.class, () \-\> decryptor.decrypt("", VALID\_SECRET\_KEY));  
        assertThrows(DecryptionException.class, () \-\> decryptor.decrypt("   ", VALID\_SECRET\_KEY));  
    }

    @Test  
    @DisplayName("What-if: Khóa bí mật bị null hoặc rỗng")  
    void testDecrypt\_NullOrEmptySecretKey() {  
        assertThrows(DecryptionException.class, () \-\> decryptor.decrypt(validEncryptedPassword, null));  
        assertThrows(DecryptionException.class, () \-\> decryptor.decrypt(validEncryptedPassword, ""));  
    }

    @Test  
    @DisplayName("What-if: Sai khóa giải mã (Gây ra BadPaddingException)")  
    void testDecrypt\_WrongSecretKey() {  
        String wrongKey \= "WrongKey123456";  
          
        DecryptionException exception \= assertThrows(DecryptionException.class,   
            () \-\> decryptor.decrypt(validEncryptedPassword, wrongKey));  
              
        assertEquals("Quá trình giải mã thất bại do lỗi cấu trúc dữ liệu hoặc sai khóa bảo mật.", exception.getMessage());  
    }

    @Test  
    @DisplayName("What-if: Chuỗi bị hỏng định dạng Base64 (Gây ra IllegalArgumentException)")  
    void testDecrypt\_InvalidBase64Format() {  
        String corruptedBase64 \= "Đây không phải chuỗi Base64\!@\#";  
          
        DecryptionException exception \= assertThrows(DecryptionException.class,   
            () \-\> decryptor.decrypt(corruptedBase64, VALID\_SECRET\_KEY));  
              
        assertEquals("Quá trình giải mã thất bại do lỗi cấu trúc dữ liệu hoặc sai khóa bảo mật.", exception.getMessage());  
    }  
}

### **Điểm nhấn Bảo mật trong kiến trúc này:**

* **Chống rò rỉ qua Stack Trace:** Bằng cách gói gọn GeneralSecurityException và IllegalArgumentException vào trong DecryptionException nhưng **không truyền tham số** e vào constructor của Exception mới, chúng ta cắt đứt hoàn toàn việc Java tự động in các tham số nhạy cảm (nếu có) ra console/log của hệ thống vận hành.  
* **Thông điệp Lỗi "Đồng nhất" (Uniform Error Message):** Dù lỗi là do sai key (BadPaddingException) hay lỗi Base64 (IllegalArgumentException), hệ thống chỉ trả về một thông báo duy nhất. Điều này ngăn chặn kỹ thuật Tấn công dựa trên phản hồi (Oracle Padding Attack), nơi Hacker cố ý truyền dữ liệu rác để xem hệ thống phản hồi lỗi gì nhằm dò đoán cấu trúc mã hóa.

