# Hướng dẫn đăng VrtFido lên Chrome Web Store (Lần đầu)

Tài liệu này gom đầy đủ toàn bộ nội dung và tệp hình ảnh cho **Mục 2 (Store Listing)** và **Mục 3 (Privacy Practices)** trên [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole/), theo đúng thứ tự các ô nhập trên giao diện web.

> [!IMPORTANT]
> Trước khi gửi duyệt, đảm bảo repo `https://github.com/manhavn/vrtfido` đang ở chế độ **Public** để đường dẫn `PRIVACY.md` truy cập được khi reviewer kiểm tra.

---

## Bước 0 — Upload gói `.zip`

1. Mở [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole/) → bấm **+ New Item**.
2. Kéo thả tệp gói đã build:
   - `releases/vrtfido-chrome.zip` (đã loại bỏ `key` và `browser_specific_settings` qua `./build-chrome.sh`).

---

## Phần A — Tab Store Listing (Mục 2)

### 1. Product details

- **Default language (Ngôn ngữ mặc định):** `English` (khớp với `"default_locale": "en"` trong `manifest.json`).
  - *Gợi ý:* Bạn có thể bấm **Add language → Vietnamese** để hiển thị thêm bản Tiếng Việt trên Store (dán phần mô tả Tiếng Việt bên dưới).
- **Category (Danh mục):** chọn `Privacy & Security` (hoặc `Developer Tools` nếu muốn nhấn mạnh công cụ cho kỹ sư bảo mật / phát triển).
- **Title (Tên trên Store):** tự động lấy từ `_locales/*/messages.json` (`VrtFido Passkey Provider`).

#### Description — Bản English (cho ngôn ngữ mặc định `English`)

```text
VrtFido Passkey Provider is a virtual FIDO2/WebAuthn authenticator extension that lets you create and sign in with passkeys on any website by forwarding WebAuthn ceremonies to a VrtFido server you run yourself (default http://127.0.0.1:10209, or your own remote host).

KEY FEATURES:
• Create and authenticate with WebAuthn passkeys across websites (navigator.credentials.create / get).
• Explicit on-page approval dialog (Approve / Cancel) showing the website domain, account, and target server address before any data is transmitted.
• Multi-account radio selector when multiple passkeys exist for the same site.
• Real-time daemon status badge, customizable HTTP/HTTPS host & port settings, JSON backup export/import, and quick access to the VrtFido Web CMS Dashboard.
• Bilingual English & Vietnamese interface.

REQUIREMENTS:
Requires the free, open-source VrtFido CLI daemon running locally or on your own server:
  mise use -g github:manhavn/vrtfido
  vrtfido --daemon

PRIVACY & SECURITY NOTE:
• No developer-operated backend, no analytics, no tracking, and no advertising.
• Data is sent only to the server address you configure and only after you press Approve.
• Intended for security professionals, developers, and self-hosted setups rather than general-purpose consumer password management.
```

#### Description — Bản Tiếng Việt (nếu bạn bấm *Add language → Vietnamese*)

```text
VrtFido Passkey Provider là tiện ích trình duyệt đóng vai trò trình xác thực FIDO2/WebAuthn ảo (Passkey), kết nối trực tiếp tới máy chủ VrtFido do chính bạn tự chạy (mặc định http://127.0.0.1:10209 hoặc máy chủ riêng của bạn).

TÍNH NĂNG CHÍNH:
• Tạo và đăng nhập Passkey trên mọi trang web hỗ trợ WebAuthn (navigator.credentials.create / get).
• Hộp thoại xác nhận minh bạch (Approve / Cancel) luôn hiển thị trên trang để bạn kiểm tra tên miền website, tài khoản và địa chỉ máy chủ nhận dữ liệu trước khi gửi.
• Hỗ trợ chọn nhiều tài khoản Passkey trên cùng một trang web.
• Quản lý kết nối máy chủ linh hoạt (HTTP/HTTPS, Host/Port) và danh sách Passkey ngay trong popup tiện ích.
• Xuất / Nhập sao lưu JSON và mở nhanh Web CMS Dashboard của máy chủ VrtFido.
• Hỗ trợ song ngữ Tiếng Việt và Tiếng Anh.

YÊU CẦU CÀI ĐẶT:
Tiện ích cần chạy kèm máy chủ VrtFido CLI trên máy của bạn hoặc trên máy chủ riêng:
  mise use -g github:manhavn/vrtfido
  vrtfido --daemon

QUYỀN RIÊNG TƯ & LƯU Ý BẢO MẬT:
• Không có máy chủ của nhà phát triển, không phân tích hành vi, không theo dõi hay quảng cáo.
• Mọi dữ liệu chỉ được gửi tới địa chỉ máy chủ bạn cấu hình và chỉ sau khi bạn bấm Approve.
• Công cụ này được thiết kế dành cho chuyên gia bảo mật, lập trình viên và môi trường tự lưu trữ (self-hosted), không thay thế trình quản lý mật khẩu thương mại cho người dùng phổ thông.
```

---

### 2. Graphic assets (Tệp ảnh sẵn sàng trong `store/chrome/`)

Tất cả ảnh chụp màn hình và promo tile đều đã xuất ở định dạng **PNG 24-bit RGB (không có kênh alpha trong suốt)** đúng chuẩn Chrome Web Store:

| Mục trên Dashboard | Kích thước chuẩn | Bắt buộc? | Đường dẫn tệp kéo thả |
| :--- | :--- | :--- | :--- |
| **Store icon** | `128×128` PNG | Có | `store/chrome/store-icon-128x128.png` |
| **Screenshot 1** *(Approval Dialog)* | `1280×800` RGB PNG | Có (tối thiểu 1 ảnh) | `store/chrome/screenshot-1-approval-dialog.png` |
| **Screenshot 2** *(Popup Dashboard)* | `1280×800` RGB PNG | Khuyến nghị | `store/chrome/screenshot-2-popup-dashboard.png` |
| **Screenshot 3** *(Account Picker)* | `1280×800` RGB PNG | Khuyến nghị | `store/chrome/screenshot-3-account-picker.png` |
| **Small promo tile** | `440×280` RGB PNG | Khuyến nghị | `store/chrome/promo-small-440x280.png` |
| **Marquee promo tile** | `1400×560` RGB PNG | Tùy chọn | `store/chrome/promo-marquee-1400x560.png` |

---

### 3. Additional fields

- **Official URL / Homepage URL:**
  ```text
  https://github.com/manhavn/vrtfido
  ```
- **Support URL:**
  ```text
  https://github.com/manhavn/vrtfido/issues
  ```
- **Mature content:** Bỏ trống (không tích).

---

## Phần B — Tab Privacy Practices (Mục 3)

*(Khớp hoàn toàn với `PRIVACY.md`, `store/REVIEW-CHECKLIST.md` và mã nguồn thực tế của extension)*

### 1. Single purpose description

```text
VrtFido is a virtual FIDO2/WebAuthn authenticator. It lets the user create and use passkeys on any website by forwarding WebAuthn requests to a VrtFido server the user runs (by default on 127.0.0.1:10209), after the user approves each request in an on-page dialog.
```

### 2. Permission justification

- **`storage`**:
  ```text
  Stores the user's VrtFido server address (protocol, host, port) and the interface language in storage.sync so settings survive browser restarts. No user data is stored by the extension.
  ```

- **Host permission (`<all_urls>`)**:
  ```text
  A WebAuthn passkey request can be initiated by any website the user visits, so the content script must be present on all origins to intercept navigator.credentials.create()/get() and forward the request to the authenticator the user configured. The script only relays the WebAuthn request and shows the approval dialog; it never reads, collects or modifies page content. Nothing is transmitted anywhere unless the user presses "Approve" in that dialog.
  ```

### 3. Remote code

- Chọn: **No, I am not using remote code** *(toàn bộ JS được đóng gói sẵn trong `.zip`, không tải hay `eval` mã từ xa).*

### 4. Data usage

**CHỈ tích đúng 2 ô sau** (bỏ trống tất cả các ô còn lại):
- [x] **Authentication information**
- [x] **Personally identifiable information**

*(Tích cả 3 ô xác nhận **Limited Use / Data handling certifications** ngay bên dưới.)*

### 5. Privacy policy URL

- Điền ở mục **Privacy policy** của item (và ở tab **Account** nếu chưa điền):
  ```text
  https://github.com/manhavn/vrtfido/blob/main/PRIVACY.md
  ```

### 6. Test instructions (Reviewer notes / Testing instructions)

*(Dán ở phần Distribution / Test instructions hoặc Reviewer notes để reviewer chạy thử được ngay)*

```text
VrtFido is a client for a WebAuthn authenticator the user runs themselves, so the extension is inert without that server.

1. Install and start the VrtFido server (free, MIT licensed):
     mise use -g github:manhavn/vrtfido
     vrtfido --daemon
   On Ubuntu, grant /dev/uhid access once if you also want the native security-key path
   (`vrtfido --uhid`; the extension itself needs only the HTTP server):
     echo 'KERNEL=="uhid", MODE="0666"' | sudo tee /etc/udev/rules.d/99-uhid.rules
   The server then listens on http://127.0.0.1:10209 and the extension's popup shows a green
   "active" badge.
2. Open https://webauthn.io, type any username and click "Register".
3. The extension shows an approval dialog; press "Approve" (set a 6-digit PIN if prompted).
4. The site confirms registration. Sign out and use "Authenticate" with the same username to test
   the login path.

No account, credentials or payment are required. If the server is not running the extension shows
"cannot connect" and sends nothing.
```

---

## Phần C — Checklist gửi duyệt (Tab Distribution / Save & Submit)

1. Kiểm tra mục **Visibility** (`Public` cho mọi người, `Unlisted` nếu chỉ chia sẻ link, hoặc `Private`).
2. Vào tab **Account** (trên menu trái Dashboard) đảm bảo đã điền **Contact email**, bấm xác minh email, và điền **Privacy policy URL** nếu Dashboard yêu cầu ở cấp tài khoản.
3. Bấm **Save Draft** → kiểm tra không còn cảnh báo đỏ ở tất cả các tab → bấm **Submit for Review**.
