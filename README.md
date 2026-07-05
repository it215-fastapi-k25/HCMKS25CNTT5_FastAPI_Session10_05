# Báo cáo phân tích: API Đăng ký thẻ thành viên

**Endpoint:** `POST /memberships`
**Mục tiêu:** Xử lý bẫy ràng buộc khóa ngoại (Foreign Key) bằng lệnh SELECT xác thực trước khi INSERT, kiểm soát toàn diện cấu trúc response 6 trường.

---

## Phần 1: Mô tả luồng dữ liệu

### Sơ đồ luồng xử lý (ASCII)

```
Client POST /memberships
{"card_number": "VIP-001", "customer_id": 888}
      |
      v
BUOC 1: SELECT xac thuc Foreign Key
  customer = db.query(CustomerModel)
               .filter(CustomerModel.id == customer_id)
               .first()
      |
  +---+----+
customer      customer
== None       != None
  |               |
  v               v
raise 404      BUOC 2: SELECT kiem tra trung card_number
"Khach hang      existing_card = db.query(MembershipModel)
khong ton tai                    .filter(MembershipModel.card_number == card_number)
tren he thong"                   .first()
                    |
                +---+----+
            existing       existing
            != None        == None
                |               |
                v               v
            raise 400       BUOC 3: db.add(new_membership)
            "Ma so the           try:
            thanh vien               db.commit()
            nay da duoc              db.refresh(new_membership)
            su dung"             except IntegrityError:
                                     db.rollback()
                                     raise 400 (lop phong thu race condition)
                                     |
                                     v
                                 return 201 Created
                                     |
                                     v
                             finally: db.close()
```

### Diễn giải logic quyết định

1. **Điều kiện gọi `db.add()` (cho phép INSERT):** Chỉ khi cả hai điều kiện sau đồng thời đúng:
   - `customer_id` Client gửi lên **phải tồn tại** trong bảng `customers` (xác thực qua `.filter().first()`)
   - `card_number` Client gửi lên **chưa từng được sử dụng** bởi bất kỳ bản ghi nào khác trong bảng `memberships`

2. **Điều kiện kích hoạt `raise HTTPException`:**
   - Nếu bước SELECT xác thực `customer_id` trả về `None` → chặn ngay, không được chạm tới `db.add()` → `404 Not Found`
   - Nếu bước SELECT kiểm tra `card_number` trả về một bản ghi đã tồn tại → chặn ngay → `400 Bad Request`
   - Nếu vượt qua cả 2 lớp kiểm tra ở tầng ứng dụng nhưng MySQL vẫn ném `IntegrityError` (do race condition — 2 request cùng lúc) → bắt lỗi ở tầng `except`, `rollback()` rồi trả `400 Bad Request`

3. **Nguyên tắc cốt lõi:** Không bao giờ để MySQL tự phát hiện lỗi ràng buộc khóa ngoại hay unique bằng cách chạy thẳng `INSERT` — luôn dùng `SELECT` để xác thực dữ liệu tồn tại **trước**, biến lỗi kỹ thuật database (`ForeignKeyViolationError`, `IntegrityError`) thành lỗi nghiệp vụ rõ ràng, có kiểm soát.

---

## Phần 2: Sản phẩm hoàn chỉnh

Áp dụng chuẩn **Unified Envelope 6 trường** (`statusCode`, `message`, `data`, `error`, `timestamp`, `path`) đồng bộ cho cả response thành công lẫn thất bại, cùng global exception handler tuân thủ OWASP A05 (không lộ Stack Trace).

```python
import logging
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Depends, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import declarative_base, sessionmaker, Session

logger = logging.getLogger("uvicorn.error")

# ==================== CẤU HÌNH DATABASE ====================
DATABASE_URL = "mysql+pymysql://root:password@localhost:3306/crm_db"
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# ==================== MODEL (ORM) ====================
class CustomerModel(Base):
    __tablename__ = "customers"

    id = Column(Integer, primary_key=True)
    name = Column(String(100))


class MembershipModel(Base):
    __tablename__ = "memberships"

    id = Column(Integer, primary_key=True)
    card_number = Column(String(50), unique=True)
    customer_id = Column(Integer, ForeignKey("customers.id"))  # Liên kết khóa ngoại


# ==================== SCHEMA (Pydantic) ====================
class MembershipCreate(BaseModel):
    card_number: str
    customer_id: int


# ==================== HELPER: CẤU TRÚC RESPONSE 6 TRƯỜNG ====================
def build_envelope(
    request: Request,
    status_code: int,
    message: str,
    data=None,
    error=None,
):
    """Đóng gói mọi response (thành công/thất bại) theo cấu trúc đồng nhất 6 trường."""
    return {
        "statusCode": status_code,
        "message": message,
        "data": data,
        "error": error,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "path": str(request.url.path),
    }


# ==================== DEPENDENCY: SESSION AN TOÀN ====================
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()  # Luôn giải phóng connection về pool


# ==================== HELPER FUNCTIONS TRUY VẤN ====================
def find_customer_by_id(db: Session, customer_id: int):
    """Xác thực khách hàng có tồn tại hay không (kiểm tra Foreign Key thủ công)."""
    return db.query(CustomerModel).filter(CustomerModel.id == customer_id).first()


def find_membership_by_card_number(db: Session, card_number: str):
    """Kiểm tra mã thẻ đã được sử dụng hay chưa."""
    return (
        db.query(MembershipModel)
        .filter(MembershipModel.card_number == card_number)
        .first()
    )


# ==================== APP ====================
app = FastAPI()


# ---------- Global Exception Handler (OWASP A05 - chặn Stack Trace) ----------
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content=build_envelope(
            request=request,
            status_code=exc.status_code,
            message=exc.detail,
            data=None,
            error=exc.detail,
        ),
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Lỗi hệ thống không lường trước tại path={request.url.path}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=build_envelope(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            message="Đã có lỗi xảy ra ở hệ thống, vui lòng thử lại sau",
            data=None,
            error="Internal Server Error",
        ),
    )


# ---------- API chính ----------
@app.post("/memberships", status_code=status.HTTP_201_CREATED)
def create_membership(
    payload: MembershipCreate, request: Request, db: Session = Depends(get_db)
):
    # BƯỚC 1: SELECT xác thực Foreign Key - khách hàng phải tồn tại trước
    customer = find_customer_by_id(db, payload.customer_id)
    if customer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Khách hàng không tồn tại trên hệ thống",
        )

    # BƯỚC 2: SELECT kiểm tra trùng card_number
    existing_card = find_membership_by_card_number(db, payload.card_number)
    if existing_card is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã số thẻ thành viên này đã được sử dụng",
        )

    # BƯỚC 3: Khởi tạo object mới và ghi xuống MySQL
    new_membership = MembershipModel(
        card_number=payload.card_number,
        customer_id=payload.customer_id,
    )
    db.add(new_membership)

    try:
        db.commit()
        db.refresh(new_membership)
    except IntegrityError:
        # Lớp phòng thủ thứ 2: race condition hoặc vi phạm FK/unique ở phút chót
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã số thẻ thành viên này đã được sử dụng",
        )
    except SQLAlchemyError:
        db.rollback()
        logger.exception(
            f"Lỗi ghi database khi tạo membership card_number={payload.card_number}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Đã có lỗi xảy ra ở hệ thống, vui lòng thử lại sau",
        )

    # BƯỚC 4: Trả về kết quả thành công theo đúng cấu trúc 6 trường
    return build_envelope(
        request=request,
        status_code=status.HTTP_201_CREATED,
        message="Tạo thẻ thành viên thành công",
        data={
            "id": new_membership.id,
            "card_number": new_membership.card_number,
            "customer_id": new_membership.customer_id,
        },
        error=None,
    )
```

### Ví dụ response theo 3 kịch bản bẫy dữ liệu

**1. Thành công (201):**
```json
{
    "statusCode": 201,
    "message": "Tạo thẻ thành viên thành công",
    "data": {"id": 1, "card_number": "VIP-001", "customer_id": 5},
    "error": null,
    "timestamp": "2026-07-05T10:00:00+00:00",
    "path": "/memberships"
}
```

**2. `customer_id = 888` không tồn tại (404):**
```json
{
    "statusCode": 404,
    "message": "Khách hàng không tồn tại trên hệ thống",
    "data": null,
    "error": "Khách hàng không tồn tại trên hệ thống",
    "timestamp": "2026-07-05T10:01:00+00:00",
    "path": "/memberships"
}
```

**3. `card_number` đã tồn tại (400):**
```json
{
    "statusCode": 400,
    "message": "Mã số thẻ thành viên này đã được sử dụng",
    "data": null,
    "error": "Mã số thẻ thành viên này đã được sử dụng",
    "timestamp": "2026-07-05T10:02:00+00:00",
    "path": "/memberships"
}
```

---

## Ba điểm mấu chốt của bài toán này

1. **Xác thực khóa ngoại thủ công ở tầng ứng dụng** — SQLAlchemy/MySQL sẽ tự chặn vi phạm FK ở tầng database, nhưng để trả về lỗi nghiệp vụ rõ ràng (`404` thay vì `500`), bắt buộc phải chủ động `SELECT` kiểm tra `customer_id` tồn tại trước khi `INSERT`.
2. **Thứ tự kiểm tra ảnh hưởng đến trải nghiệm lỗi** — kiểm tra Foreign Key (`customer_id`) trước, kiểm tra Unique (`card_number`) sau, giúp thông báo lỗi luôn phản ánh đúng nguyên nhân gốc, tránh gây nhầm lẫn cho nhân viên nhập liệu.
3. **Global Exception Handler đảm bảo tính đồng nhất** — dù lỗi nghiệp vụ (`HTTPException`) hay lỗi hệ thống không lường trước (`Exception`), Client luôn nhận về đúng cấu trúc 6 trường, không có ngoại lệ nào "lọt lưới" trả về định dạng lỗi mặc định của FastAPI.