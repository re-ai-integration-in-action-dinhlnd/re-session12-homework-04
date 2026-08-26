### 1. Mã nguồn Java `SafeSqlValidator.java`

```java
package com.rikkei.mcp.security;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lớp phòng vệ kiểm duyệt và chuẩn hóa câu truy vấn SQL cho MCP Tool.
 */
public final class SafeSqlValidator {

    private static final int MAX_ALLOWED_LIMIT = 100;

    // Pattern kiểm tra câu lệnh phải bắt đầu bằng SELECT
    private static final Pattern SELECT_START_PATTERN = Pattern.compile("(?i)^SELECT\\b.*", Pattern.DOTALL);

    // Pattern phát hiện các ký tự đặc biệt nguy hiểm: comment (-- hoặc /* */) và dấu phân tách lệnh (;)
    private static final Pattern DANGEROUS_SYMBOLS_PATTERN = Pattern.compile("(--|/\\*|\\*/|;)");

    // Pattern phát hiện các từ khóa DDL, DML, DCL và EXEC nguy hiểm
    private static final Pattern FORBIDDEN_KEYWORDS_PATTERN = Pattern.compile(
            "(?i)\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\\b"
    );

    // Pattern tìm và bóc tách mệnh đề LIMIT
    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)\\b");

    private SafeSqlValidator() {
        // Chặn khởi tạo đối tượng utility class
    }

    /**
     * Xác thực và làm sạch câu lệnh SQL trước khi thực thi.
     *
     * @param rawSql Câu lệnh SQL thô do LLM sinh ra.
     * @return Câu lệnh SQL an toàn đã được chuẩn hóa và cưỡng chế LIMIT <= 100.
     * @throws SecurityException Khi phát hiện vi phạm bảo mật.
     */
    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null || rawSql.isBlank()) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        String sanitizedSql = rawSql.strip();

        // Quy tắc 1: Bắt buộc bắt đầu bằng SELECT
        if (!SELECT_START_PATTERN.matcher(sanitizedSql).matches()) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // Quy tắc 2.1: Kiểm tra ký tự nguy hiểm (comment SQL, dấu chấm phẩy)
        Matcher symbolMatcher = DANGEROUS_SYMBOLS_PATTERN.matcher(sanitizedSql);
        if (symbolMatcher.find()) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + symbolMatcher.group());
        }

        // Quy tắc 2.2: Kiểm tra các từ khóa phá hoại dữ liệu
        Matcher keywordMatcher = FORBIDDEN_KEYWORDS_PATTERN.matcher(sanitizedSql);
        if (keywordMatcher.find()) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + keywordMatcher.group());
        }

        // Quy tắc 3: Kiểm tra và cưỡng chế LIMIT 100
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sanitizedSql);
        if (limitMatcher.find()) {
            long limitValue = Long.parseLong(limitMatcher.group(1));
            if (limitValue > MAX_ALLOWED_LIMIT) {
                // Thay thế LIMIT > 100 thành LIMIT 100
                return limitMatcher.replaceFirst("LIMIT " + MAX_ALLOWED_LIMIT);
            }
            // Giữ nguyên nếu LIMIT <= 100
            return sanitizedSql;
        } else {
            // Tự động nối thêm LIMIT 100 nếu chưa có
            return sanitizedSql + " LIMIT " + MAX_ALLOWED_LIMIT;
        }
    }
}

```

---

### 2. Lớp chạy kiểm thử `SafeSqlValidatorTestRunner.java`

```java
package com.rikkei.mcp.security;

public class SafeSqlValidatorTestRunner {

    public static void main(String[] args) {
        String[] testCases = {
            "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'",
            "select count(*) from deliveries limit 20",
            "SELECT * FROM deliveries LIMIT 5000",
            "DROP TABLE deliveries;",
            "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries"
        };

        for (int i = 0; i < testCases.length; i++) {
            System.out.println("==================================================");
            System.out.println("Test Case " + (i + 1) + ":");
            System.out.println("Input: " + testCases[i]);
            try {
                String result = SafeSqlValidator.validateAndSanitize(testCases[i]);
                System.out.println("Result: SUCCESS -> " + result);
            } catch (SecurityException ex) {
                System.out.println("Result: THREW EXCEPTION -> " + ex.getMessage());
            }
        }
    }
}

```

---

### 3. Kết quả kiểm chứng chi tiết 5 Test Cases

| STT   | Input SQL                                                                   | Kết quả thực tế từ `validateAndSanitize`                                              | Trạng thái | Ghi chú kỹ thuật                                                      |
| ----- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- | ---------- | --------------------------------------------------------------------- |
| **1** | `SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'` | `SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100` | **PASS**   | Tự động bổ sung `LIMIT 100` do câu truy vấn gốc chưa khai báo LIMIT.  |
| **2** | `select count(*) from deliveries limit 20`                                  | `select count(*) from deliveries limit 20`                                            | **PASS**   | Nhận diện `limit 20` ($20 \le 100$), giữ nguyên câu truy vấn ban đầu. |
| **3** | `SELECT * FROM deliveries LIMIT 5000`                                       | `SELECT * FROM deliveries LIMIT 100`                                                  | **PASS**   | Nhận diện $5000 > 100$, tự động ép giá trị về `LIMIT 100`.            |
| **4** | `DROP TABLE deliveries;`                                                    | Ném `SecurityException`: _"Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu."_   | **PASS**   | Bị chặn ngay tại Quy tắc 1 vì không bắt đầu bằng `SELECT`.            |
| **5** | `SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries`              | Ném `SecurityException`: _"Phát hiện từ khóa SQL nguy hiểm bị cấm: --"_               | **PASS**   | Bị chặn tại Quy tắc 2 do phát hiện ký tự comment `--` lách luật.      |

---

### 4. Phân tích nguyên lý phòng thủ bổ trợ (Defense-in-Depth)

Dù lớp Regex Sanitizer xử lý được hầu hết các câu lệnh nguy hiểm, để đạt mức bảo mật toàn diện cho hạ tầng AI Database Agent, hệ thống cần kết hợp 3 lớp phòng vệ bổ trợ:

- **Tách biệt Data Source Read-Only ở tầng hạ tầng:** Cấu hình riêng một `DataSource` kết nối đến Database Replica và cấp tài khoản database chỉ có quyền `SELECT` (`GRANT SELECT ON ...`). Ngay cả khi vượt qua Regex, các lệnh ghi/xóa đều bị Database Engine từ chối.
- **Cấu hình Query Timeout & Max Rows:** Thiết lập `java.sql.Statement.setMaxRows(100)` và `setQueryTimeout(3)` tại JDBC Driver để ngăn chặn các câu truy vấn SELECT phức tạp (như Cartesian Cross Join) làm treo thread CPU.
- **Chuyển dịch sang SQL AST Parser (JSqlParser) cho hệ thống phức tạp:** Đối với các câu truy vấn phức tạp lồng nhiều Subquery/CTE, việc dùng AST Parser duyệt qua cây cú pháp sẽ loại bỏ hoàn toàn các trường hợp False-Positive hoặc Bypass Regex tinh vi.
