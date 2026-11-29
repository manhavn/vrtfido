# Kiểm thử kết nối nền trên Android (VrtFido 0.4.2)

## Kết quả mong đợi

Bật công tắc dịch vụ **một lần** từ giao diện. VrtFido dùng `VrtfidoService`
(`specialUse` Foreground Service; `stopWithTask=false`) để giữ daemon Rust và tác vụ
đồng bộ database, không phụ thuộc vào Activity. Thông báo foreground vẫn tồn tại
khi người dùng bấm Home, chuyển app hoặc vuốt bỏ task từ màn hình Recent Apps
(trên những thiết bị tuân theo vòng đời service chuẩn). Hoạt động nền kéo dài sẽ
ảnh hưởng thời lượng pin.

`START_STICKY` yêu cầu Android phục hồi service sau khi tiến trình bị hệ thống thu
hồi, nhưng Android có quyền trì hoãn/không khởi chạy lại. Đây **không** phải cam
kết kết nối 24/7, đặc biệt với ROM có cơ chế dọn tiến trình riêng.

## Chạy nền khi từ chối quyền thông báo (Android 13+)

- `POST_NOTIFICATIONS` **không** phải quyền bắt buộc để mở Foreground Service.
  `MainActivity` yêu cầu khởi động service **trước** khi hỏi quyền; người dùng có
  thể chọn **Không cho phép**, bỏ qua hộp thoại, hoặc tắt notification trong
  Settings mà daemon vẫn được phép chạy. Chỉ hỏi quyền một lần khi bật thủ công.
- Dịch vụ **luôn** gọi `startForeground(...)` với Notification hợp lệ; Android
  13+ có thể ẩn nó khỏi ngăn thông báo nếu bị từ chối quyền, nhưng vẫn hiển thị
  trạng thái Foreground Service trong Task Manager. Không cố tạo "dịch vụ ẩn"
  vi phạm mô hình hệ thống. Với Android 12 trở xuống, notification FGS vẫn có thể
  hiển thị theo chính sách hệ thống.
- Sau khi native listener sẵn sàng (hoặc cần restart), Service dùng API
  `startForeground` để cập nhật thông báo mà không phụ thuộc quyền đăng thông
  báo thường; cập nhật thất bại không được dừng vòng watchdog/native daemon.
- Nếu người dùng từng từ chối và sau này muốn thấy notification, bật lại ở
  **Cài đặt Android → Ứng dụng → VrtFido → Thông báo**. Không cần sửa DB/cấu hình.

### Thử quyền bị từ chối (cần điện thoại thật để xác nhận)

1. Android 13+: mở app, bật service và nhấn **Không cho phép** khi được hỏi
   thông báo. Đợi status **đang phục vụ**, xác nhận Web CMS qua URL cấu hình.
2. Bấm Home, chuyển sang ứng dụng khác, tắt màn hình 10–30 phút. Mở URL hoặc
   thực hiện FIDO2 operation, xác nhận server vẫn đáp ứng.
3. Nếu có ADB, có thể mô phỏng việc thu hồi quyền khi service đang chạy:

   ```sh
   adb shell pm revoke com.vrtfido android.permission.POST_NOTIFICATIONS
   adb shell dumpsys activity services com.vrtfido
   adb logcat -d -s VrtfidoService VrtfidoBoot
   ```

4. Reboot, mở khóa lần đầu và **không mở app**. Dùng `dumpsys activity services`
   và Web CMS kiểm tra `BootReceiver` khôi phục daemon dù quyền vẫn bị từ chối.
5. Bật lại notification qua Settings, tắt/bật service, xác nhận trạng thái thông
   báo phản ánh đúng **đang khởi động** → **đang phục vụ**. Không có lỗi startup
   khi đổi quyền.

**Giới hạn:** việc không cấp quyền notification không gây mất quyền Foreground
Service, nhưng OEM battery saver / Force Stop vẫn có thể dừng hoặc chặn tự chạy.
Không thể bảo đảm 24/7 trên mọi ROM và mọi tình trạng Doze.

## Tự khởi động sau khi reboot (sửa trên Android 0.4.2)

- `START_STICKY` **không** có nghĩa là tự chạy sau reboot. `BootReceiver` nhận
  `BOOT_COMPLETED` hoặc `MY_PACKAGE_REPLACED`, đọc `daemon_running` và chỉ yêu cầu
  bật Foreground Service khi người dùng đã chủ động để ON. Không thêm kỳ kết nối
  mới vào remote DB, không đọc/ghi dữ liệu qua mạng ở `BootReceiver`.
- Chỉ kích hoạt khi **đã mở khóa điện thoại lần đầu** kể từ reboot, vì Settings,
  SQLite shadow/queue và DB token nằm trong credential-encrypted storage. Không
  dùng `LOCKED_BOOT_COMPLETED` hay chuyển bí mật sang device-protected storage.
- Tiêu đề notification hiển thị **đang khởi động** cho đến khi JNI báo HTTP
  listener đã bind. Nếu khởi động thất bại, service tự dừng và bỏ notification;
  trạng thái ON người dùng đã lưu được giữ để có thể thử khi Activity mở lại.
- Không bảo đảm auto-start trên firmware có chính sách OEM hạn chế autostart,
  Foreground Service, Doze; không hồi sinh sau user Force Stop.

### Kiểm thử reboot thực tế

1. Mở app, cấu hình DB và bật dịch vụ; xác nhận URL trả HTTP 200 ở `/api/health`.
2. Khởi động lại điện thoại (`adb reboot`), mở khóa màn hình **một lần**,
   **không chạm biểu tượng VrtFido**.
3. Kiểm tra notification: trước khi sẵn sàng ghi **đang khởi động**, sau đó mới
   ghi **đang phục vụ**. Trên thiết bị có ADB, thực hiện:

   ```sh
   adb shell dumpsys activity services com.vrtfido
   adb shell curl -fsS http://127.0.0.1:10209/api/health
   adb logcat -d -s VrtfidoBoot VrtfidoService
   ```

   Nếu thiết bị không có `curl`, dùng `adb shell am start -a android.intent.action.VIEW
   -d http://127.0.0.1:10209/api/health` hoặc trình duyệt trên điện thoại.
4. Tắt dịch vụ bằng nút Stop, reboot lại; xác nhận service **không tự bật**.
5. Lặp lại với SQLite và remote DB ở trạng thái có/không có mạng. Khi remote
   offline, local shadow/queue vẫn được mở, còn nhịp reconnect/snapshot giữ
   nguyên theo Rust. Kiểm tra băng thông remote trong khoảng thời gian đủ dài.

## Kiểm thử thủ công với điện thoại thật và ADB

1. Cài cùng khóa ký với bản hiện có, mở VrtFido và bật dịch vụ. Cấp quyền thông
   báo (Android 13+) nếu muốn thấy thông báo nền. Nút "Cấu hình pin & chạy ngầm"
   hiển thị tình trạng miễn tối ưu pin của Android; trên Vivo/Xiaomi/Samsung,
   kiểm tra riêng tùy chọn cho phép hoạt động nền/không hạn chế trong App Info.
2. Kiểm tra server đang sống: mở Web Dashboard hoặc chạy lệnh `adb shell am start
   -a android.intent.action.VIEW -d http://127.0.0.1:10209` (thay port nếu đã đổi).
3. Bấm Home và mở ứng dụng khác. Đợi vài phút và thử gọi passkey hoặc mở lại
   dashboard. Thông báo dịch vụ vẫn có, công tắc vẫn bật, dữ liệu database còn.
4. Kiểm tra service qua `adb shell dumpsys activity services com.vrtfido` và
   `adb logcat -s VrtfidoService`. Vuốt bỏ giao diện VrtFido khỏi Recent Apps và
   thử lại; thao tác này **không** giống với Force Stop.
5. Tắt màn hình 10–30 phút, đổi Wi-Fi/4G và kiểm tra lại. Với database remote,
   kiểm tra khả năng offline queue và đồng bộ sau khi mạng phục hồi.
6. Thử nút **Stop Server** trên thông báo; mở VrtFido trở lại và xác nhận công
   tắc *không tự bật lại*. Bật bằng tay nếu muốn dịch vụ tiếp tục chạy.
7. Thử kích hoạt Doze (có thể ảnh hưởng các app khác):

   ```sh
   adb shell dumpsys battery unplug
   adb shell dumpsys deviceidle force-idle
   adb shell dumpsys activity services com.vrtfido
   adb shell dumpsys deviceidle unforce
   adb shell dumpsys battery reset
   ```

   Trong Doze, WakeLock **không tự cấp quyền truy cập mạng**. Có thể cần miễn
   tối ưu pin và cho phép hoạt động nền ở phần cài đặt của hãng.

## Kiểm soát lưu lượng remote DB

- **Không kiểm tra remote DB theo vòng lặp UI/Android service.** UI polling mỗi 2 giây chỉ đọc trạng thái `VrtfidoService`; watchdog mỗi 3 giây chỉ gọi JNI `isDaemonRunning()` (không truy vấn HTTP hoặc DB remote).
- Giữ nguyên `src/db/resilient.rs`: snapshot khi nhàn rỗi là **300 giây**, retry khi mất kết nối dùng **backoff** (từ ~200ms, tối đa 30 giây khi không có ghi chờ; tối đa 3 giây khi có ghi chờ). Đây là tần suất hiện có, không phải cố định 5 giây.
- `MainActivity` chỉ gửi cập nhật daemon settings tới SQLite/queue khi **tham số cấu hình đổi**; đổi app, mở lại màn hình, xoay màn hình, hay khởi động lại service với cùng cấu hình không được đẩy một bản ghi settings mới.
- Có thể đo và so sánh số request/query thực tế trên remote DB trong hai ca: để app ở foreground 10 phút và chuyển sang app khác 10 phút **không phát sinh thao tác ghi**. Sau khi snapshot đầu tiên hoàn tất, chỉ kỳ snapshot 300 giây được phép khác nhau do lệch thời điểm; không có chu kỳ 2/3 giây từ UI/watchdog.
- Ghi thực sự, `sync_now` theo yêu cầu người dùng và reconnect sau lỗi mạng vẫn được phép chạm remote DB theo hành vi cũ. Tiến trình/thiết bị bị Android hủy rồi khởi động lại thực sự có thể gây **một lượt kết nối/snapshot ban đầu**; không thể đảm bảo tuyệt đối bằng 0 request bổ sung trong trường hợp ấy.

## Giới hạn quan trọng

- `adb shell am force-stop com.vrtfido`, thao tác **Force Stop** trong Settings
  và một số trình dọn RAM của nhà sản xuất có thể chặn khởi động lại cho đến khi
  người dùng mở app. Android không cung cấp quyền tạo tiến trình bất tử.
- Mất mạng/DB thực sự không thể giữ nguyên TCP socket; tầng `ResilientBackend`
  dùng shadow SQLite/queue để phục hồi dữ liệu khi kết nối trở lại. Tùy backend,
  tác vụ đang dang dở có thể phải thử lại.
- `specialUse` FGS phù hợp hơn `dataSync` cho daemon FIDO2 lắng nghe liên tục:
  Android 15 đặt giới hạn thời gian cho loại `dataSync`. Khi phát hành qua
  Google Play, cần khai báo chính xác mục đích `specialUse` cho quy trình xét duyệt.

## Kiểm tra băng thông remote database (bắt buộc trước khi release)

1. Dùng cùng database, cùng phiên bản dữ liệu và không chủ động ghi trong hai lần thử.
   Đo số lần kết nối/truy vấn hoặc lưu lượng trên chính remote DB trong 10-15 phút
   khi **mở giao diện**.
2. Bấm Home, mở ứng dụng khác, không thay đổi cài đặt daemon và đo lại trong cùng
   khoảng thời gian. Không mở Web CMS hoặc phát sinh passkey để tránh thêm tải.
3. Số lần đồng bộ idle không được tăng chỉ vì app chạy nền: một snapshot lúc
   mới kết nối (nếu có) và chu kỳ snapshot idle **300 giây** như mã Rust gốc.
   Mất kết nối áp dụng backoff gốc (tối đa 30 giây lúc không có queue; tối đa
   3 giây khi đang có ghi đợi đồng bộ), không phải truy vấn mỗi 2/3 giây.
4. Bấm Home/mở lại app/xoay màn hình nhiều lần, kiểm tra `POST /api/settings`
   không lặp nếu cấu hình daemon không thay đổi. Một thay đổi cấu hình thật
   được phép tạo một lần mirror vào SQLite queue.
5. Kiểm tra việc mất mạng/khôi phục mạng và offline write queue riêng.
   Lưu ý Android/OEM có thể trì hoãn sync trong Doze và thực hiện khi thức dậy;
   đo lưu lượng trong cửa sổ đủ dài, không kết luận từ một thời điểm tức thời.

Watchdog Android chỉ kiểm tra JNI `isDaemonRunning()` cục bộ mỗi 3 giây.
UI chỉ đọc trạng thái Service; hai nhịp kiểm tra này **không** truy vấn remote DB.
Không thêm `WorkManager`, HTTP keepalive hoặc timer để chủ động thăm dò remote.
