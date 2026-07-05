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
DATABASE_URL = "mysql+pymysql://root:Quocthinh3010%40@localhost:3306/crm_db"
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