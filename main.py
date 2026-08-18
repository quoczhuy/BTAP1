# Lỗ hổng bảo mật trong hệ thống xuất phát từ hàm get_current_user, cụ thể là tại dòng lệnh payload = jwt.get_unverified_claims(token), đồng thời hệ thống cũng đang thiếu đi logic kiểm tra trạng thái hoạt động của tài khoản trước khi trả về dữ liệu. Việc sử dụng get_unverified_claims() là vô cùng rủi ro vì hàm này chỉ đơn thuần giải mã (decode) chuỗi Base64 của phần Payload mà không hề sử dụng khóa bí mật (SECRET_KEY) để đối chiếu và xác thực chữ ký (Signature). Lỗ hổng này cho phép kẻ tấn công dễ dàng chỉnh sửa thông tin bên trong token, chẳng hạn như thay đổi trường sub để mạo danh một tài khoản khác, mà server vẫn chấp nhận coi đó là token hợp lệ. Bên cạnh đó, do bỏ qua quy trình xác minh chuẩn, hàm này cũng phớt lờ luôn việc kiểm tra hạn sử dụng (trường exp), khiến các token dù đã hết hạn từ lâu vẫn có thể được sử dụng để qua mặt bước xác thực.
# Để làm rõ những lỗ hổng này, chúng ta có thể đối chiếu qua các kịch bản kiểm thử (test case). Ở kịch bản đầu tiên sử dụng token hợp lệ của một tài khoản đang hoạt động, hệ thống hiện tại trả về mã HTTP 200 OK, hoàn toàn khớp với kết quả mong đợi. Tuy nhiên, ở kịch bản thứ hai khi gọi API tạo ra một token đã hết hạn, kết quả thực tế là hệ thống vẫn cho phép truy cập và trả về mã 200 OK, trong khi kết quả đúng mong đợi phải là lỗi 401 Unauthorized do token không còn giá trị sử dụng. Tương tự, ở kịch bản thứ ba với việc sử dụng token của một tài khoản đã bị khóa, hệ thống hiện tại vẫn xử lý thành công và trả về mã 200 OK. Lẽ ra trong trường hợp này, quy tắc bảo mật chuẩn yêu cầu hệ thống phải từ chối quyền truy cập và trả về mã lỗi 403 Forbidden. 
from datetime import datetime, timedelta, timezone
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError

app = FastAPI()

SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },
    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}

@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):
    if username not in USERS:
        raise HTTPException(status_code=404, detail="User not found")

    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
            
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except JWTError:
        raise credentials_exception

    user = USERS.get(username)

    if user is None:
        raise credentials_exception

    if not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user account",
        )

    return user


@app.get("/users/me")
def read_current_user(current_user: dict = Depends(get_current_user)):
    return current_user