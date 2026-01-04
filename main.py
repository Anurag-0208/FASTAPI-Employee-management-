from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from sqlmodel import Field, Session, SQLModel, create_engine, select
from sqlalchemy import func, or_
from jose import JWTError, jwt
from typing import Optional, List
from math import ceil
from datetime import datetime, timedelta
import bcrypt

DATABASE_URL = "sqlite:///site.db"
SECRET_KEY = "anurag"  
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 300

engine = create_engine(DATABASE_URL, echo=False, connect_args={"check_same_thread": False})

app = FastAPI(title="Employee Management API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

class ShowEmployees(SQLModel):
    first_name: str = Field(index=True)
    last_name: str = Field(index=True)
    age: int = Field(index=True)
    username: str = Field(index=True, unique=True)
    role: str = Field(index=True)

class AddID(ShowEmployees):
    id: int = Field(primary_key=True)

class Employees(AddID, table=True):
    password: str = Field(index=True)

class EmployeeCreateResponse(SQLModel):
    item: List[ShowEmployees]
    message: str

class EmployeeUpdate(SQLModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    age: Optional[int] = None
    username: Optional[str] = None
    role: Optional[str] = None
    password: Optional[str] = None

def create_db_and_tables():
    SQLModel.metadata.create_all(engine)

def get_session():
    with Session(engine) as session:
        yield session

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))

def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def authenticate_user(session: Session, username: str, password: str):
    user = session.exec(select(Employees).where(Employees.username == username)).first()
    if not user:
        return False
    if not verify_password(password, user.password):
        return False
    return user

def get_current_user(token: str = Depends(oauth2_scheme), session: Session = Depends(get_session)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    
    user = session.exec(select(Employees).where(Employees.username == username)).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user

@app.on_event("startup")
def on_startup():
    create_db_and_tables()

@app.post("/register", response_model=EmployeeCreateResponse)
def register_emp(emp: Employees, session: Session = Depends(get_session)):
    emp.password = hash_password(emp.password)
    db_emp = Employees(**emp.dict())
    session.add(db_emp)
    session.commit()
    session.refresh(db_emp)
    return {"item": [db_emp], "message": "Employee registered successfully"}

@app.post("/token")
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends(), session: Session = Depends(get_session)):
    user = authenticate_user(session, form_data.username, form_data.password)
    if not user:
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    access_token = create_access_token({"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/emp", response_model=EmployeeCreateResponse)
def create_emp(emp: Employees, session: Session = Depends(get_session), current_user: Employees = Depends(get_current_user)):
    emp.password = hash_password(emp.password)
    db_emp = Employees(**emp.dict())
    session.add(db_emp)
    session.commit()
    session.refresh(db_emp)
    return {"item": [db_emp], "message": "Employee added successfully"}

@app.get("/emp")
def read_emp(
    session: Session = Depends(get_session),
    name: Optional[str] = None,
    page: int = Query(1, ge=1),
    pageSize: int = Query(5, ge=1, le=100),
    current_user: Employees = Depends(get_current_user)
):
    query = select(Employees)
    if name:
        query = query.where(
            or_(
                Employees.first_name.ilike(f"%{name}%"),
                Employees.last_name.ilike(f"%{name}%")
            )
        )
    total_items = session.exec(select(func.count()).select_from(query.subquery())).one()
    offset = (page - 1) * pageSize
    query = query.offset(offset).limit(pageSize)
    employees = session.exec(query).all()
    total_pages = ceil(total_items / pageSize) if total_items else 1
    return {
        "pagination": {"total": total_items, "total_pages": total_pages, "page": page, "pageSize": pageSize},
        "data": employees
    }

@app.get("/profile", response_model=ShowEmployees)
def read_current_user(current_user: Employees = Depends(get_current_user)):
    return current_user

@app.get("/emp/{emp_id}", response_model=AddID)
def read_emp_by_id(emp_id: int, session: Session = Depends(get_session), current_user: Employees = Depends(get_current_user)):
    employee = session.get(Employees, emp_id)
    if not employee:
        raise HTTPException(status_code=404, detail="Employee not found")
    return employee

@app.delete("/emp/{emp_id}")
def delete_emp(emp_id: int, session: Session = Depends(get_session), current_user: Employees = Depends(get_current_user)):
    employee = session.get(Employees, emp_id)
    if not employee:
        raise HTTPException(status_code=404, detail="Employee not found")
    session.delete(employee)
    session.commit()
    return {"message": "Employee deleted successfully"}

@app.put("/emp/{emp_id}", response_model=ShowEmployees)
def update_emp(emp_id: int, emp_update: EmployeeUpdate, session: Session = Depends(get_session), current_user: Employees = Depends(get_current_user)):
    employee = session.get(Employees, emp_id)
    if not employee:
        raise HTTPException(status_code=404, detail="Employee not found")
    data = emp_update.model_dump(exclude_unset=True)
    if "password" in data:
        data["password"] = hash_password(data["password"])
    for key, value in data.items():
        setattr(employee, key, value)
    session.add(employee)
    session.commit()
    session.refresh(employee)
    return employee
