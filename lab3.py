import uuid, datetime, time

# --- БАЗОВИЙ РІВЕНЬ ---

# Завдання 1.1: Розумний склад
class Product:
    tax_rate = 0.2
    def __init__(self, name, price, quantity):
        self.name, self._price, self.quantity = name, price, quantity
        self.__id = str(uuid.uuid4())[:8]
    @property
    def id(self): return self.__id
    @property
    def price(self): return self._price
    @price.setter
    def price(self, v):
        if not self.is_valid_price(v): raise ValueError("Invalid price")
        self._price = v
    def display_info(self):
        print(f"ID: {self.id}, Name: {self.name}, Price (with tax): {self.price * (1 + self.tax_rate):.2f}, Qty: {self.quantity}")
    @classmethod
    def change_tax_rate(cls, new_rate): cls.tax_rate = new_rate
    @staticmethod
    def is_valid_price(v): return isinstance(v, (int, float)) and v > 0.01 and len(str(v).split('.')[-1]) <= 2 if '.' in str(v) else True

# Завдання 1.2: Система автентифікації
class User:
    def __init__(self, username, email):
        if self.is_forbidden_username(username): raise ValueError("Forbidden username")
        self.username, self.email = username, email
    @classmethod
    def from_dict(cls, data): return cls(data['username'], data['email'])
    def get_details(self): return f"User: {self.username}, Email: {self.email}"
    @staticmethod
    def is_forbidden_username(u): return u in ['admin', 'root', 'superuser']

# --- СЕРЕДНІЙ РІВЕНЬ ---

# Завдання 2.1: Розумне логування
class SmartLogger:
    def __init__(self): self.is_active = False
    def __call__(self, msg):
        prefix = "[SESSION ACTIVE]" if self.is_active else "[IDLE]"
        print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {prefix}: {msg}")
    def __enter__(self):
        self.is_active = True
        print("--- START LOGGING SESSION ---")
        return self
    def __exit__(self, et, ev, tb):
        if et: print(f"[ERROR]: {et.__name__}")
        self.is_active = False
        print("--- END LOGGING SESSION ---")
        return False

# Завдання 2.2: Часова шкала
class Timeline:
    def __init__(self, events): self.events = list(events)
    def __len__(self): return len(self.events)
    def __getitem__(self, i):
        if isinstance(i, slice): return Timeline(self.events[i])
        if not isinstance(i, int): raise TypeError("Indices must be integers or slices")
        return self.events[i]
    def __str__(self): return "\n".join(f"{i+1}. {e}" for i, e in enumerate(self.events)) if self.events else "[Timeline is empty]"
    def __reversed__(self):
        for e in reversed(self.events): yield e


# ============================================================
# ЧАСТИНА 3: Високий рівень
# ============================================================

# --- Завдання 3.1 "Пайплайн обробки запитів" ---

class CoreProcessor:
    def __init__(self, **kwargs): super().__init__()
    def process(self, request):
        request['data'] = request['data'].lower()
        return request

class ErrorHandlerMixin:
    def __init__(self, **kwargs): super().__init__(**kwargs)
    def process(self, request):
        try:
            return super().process(request)
        except Exception as e:
            request['status']  = 'error'
            request['message'] = str(e)
            return request

class AccessControlMixin:
    def __init__(self, allowed_users=(), **kwargs):
        self.allowed_users = allowed_users
        super().__init__(**kwargs)
    def process(self, request):
        if request.get('user') not in self.allowed_users:
            raise PermissionError("Access Denied")
        return super().process(request)

class BenchmarkingMixin:
    def __init__(self, **kwargs): super().__init__(**kwargs)
    def process(self, request):
        start          = time.perf_counter()
        result         = super().process(request)
        result['time'] = time.perf_counter() - start
        return result

class EncryptionMixin:
    def __init__(self, char_map=None, **kwargs):
        self.char_map = char_map or {}
        super().__init__(**kwargs)
    def process(self, request):
        result = super().process(request)
        for old, new in self.char_map.items():
            result['data'] = result['data'].replace(old, new)
        return result

class EnterpriseProcessor(ErrorHandlerMixin, AccessControlMixin,
                          BenchmarkingMixin, EncryptionMixin, CoreProcessor):
    pass


# --- Завдання 3.2 "Рекурсивний проксі-аудитор" ---

_PRIMITIVES = (int, float, str, bool, type(None))

class AuditProxy:
    __slots__ = ('_wrapped_obj', '_history')

    def __init__(self, obj, _shared_history=None):
        object.__setattr__(self, '_wrapped_obj', obj)
        object.__setattr__(self, '_history', _shared_history if _shared_history is not None else [])

    def _wrap(self, value):
        if isinstance(value, _PRIMITIVES):
            return value
        history = object.__getattribute__(self, '_history')
        return AuditProxy(value, history)

    def _record(self, entry):
        object.__getattribute__(self, '_history').append(entry)

    def __getattribute__(self, name):
        if name in AuditProxy.__dict__ or name in ('_wrapped_obj', '_history'):
            return object.__getattribute__(self, name)

        wrapped = object.__getattribute__(self, '_wrapped_obj')
        value   = getattr(wrapped, name)

        print(f"[LOG]: Access to '{name}' of {type(wrapped).__name__}")
        self._record({'type': 'access', 'attr': name,
                      'timestamp': datetime.datetime.now().strftime('%H:%M:%S')})
        return self._wrap(value)

    def __getitem__(self, key):
        wrapped = object.__getattribute__(self, '_wrapped_obj')
        value   = wrapped[key]

        if isinstance(key, int):
            print(f"[LOG]: Access to index [{key}] (list access)")
        else:
            print(f"[LOG]: Access to '{key}' (dictionary/key access)")

        self._record({'type': 'access', 'attr': str(key),
                      'timestamp': datetime.datetime.now().strftime('%H:%M:%S')})
        return self._wrap(value)

    def __setattr__(self, name, value):
        if name in ('_wrapped_obj', '_history'):
            object.__setattr__(self, name, value)
            return

        wrapped = object.__getattribute__(self, '_wrapped_obj')
        old_val = getattr(wrapped, name, None)

        print(f"[LOG]: Update '{name}': {old_val} -> {value}")
        self._record({'type': 'update', 'attr': name, 'old': old_val, 'new': value,
                      'timestamp': datetime.datetime.now().strftime('%H:%M:%S')})
        setattr(wrapped, name, value)

    def get_history(self):
        return object.__getattribute__(self, '_history')

    def __repr__(self):
        wrapped = object.__getattribute__(self, '_wrapped_obj')
        return f"AuditProxy(wrapped: {type(wrapped).__name__})"


# ============================================================
# ТЕСТУВАННЯ
# ============================================================

if __name__ == "__main__":
    # print("--- Task 1.1 ---")
    # p = Product("Laptop", 1000, 5)
    # p.display_info()
    # Product.change_tax_rate(0.15)
    # p.display_info()

    # print("\n--- Task 1.2 ---")
    # u = User.from_dict({"username": "johndoe", "email": "john@example.com"})
    # print(u.get_details())
    # print(f"Type via instance: {type(u.get_details)}")
    # print(f"Type via class: {type(User.get_details)}")

    # print("\n--- Task 2.1 ---")
    # logger = SmartLogger()
    # logger("Program started")
    # with logger:
    #     logger("Transaction start")
    #     try:
    #         logger("DB Request")
    #         raise ConnectionError("DB Offline")
    #     except ConnectionError: pass

    # print("\n--- Task 2.2 ---")
    # tl = Timeline(["Login", "View", "Logout"])
    # print(f"Total: {len(tl)}")
    # print(f"First: {tl[0]}")
    # print("Full history:\n", tl, sep="")
    # print("Reverse order:")
    # for e in reversed(tl): print(f"<- {e}")
    # empty = Timeline([])
    # print(f"Empty: {empty}")

    # --- Task 3.1 ---
    print("\n--- Task 3.1 ---")
    enterprise_params = {"allowed_users": ["admin"], "char_map": {" ": "_", "e": "3"}}
    full_proc = EnterpriseProcessor(**enterprise_params)

    res1 = full_proc.process({"data": "Enterprise Testing", "user": "admin"})
    print(res1.get('data'))
    print('time' in res1)

    res2 = full_proc.process({"data": "Secret Data", "user": "guest"})
    print(res2)
    print('time' in res2)

    class SimpleDebugProcessor(BenchmarkingMixin, CoreProcessor): pass
    debug_proc = SimpleDebugProcessor()
    res3 = debug_proc.process({"data": "Debug Message", "user": "anyone"})
    print(res3.get('data'))
    print('time' in res3)

    # --- Task 3.2 ---
    print("\n--- Task 3.2 ---")

    class Employee:
        def __init__(self, name, position):
            self.name, self.position = name, position

    class Department:
        def __init__(self, name, chief_name, employees=None):
            self.name, self.chief_name = name, chief_name
            self.employees = employees if employees is not None else []

    e1 = Employee("Alice", "Developer")
    e2 = Employee("Bob", "QA")
    d = Department("Engineering", "Charlie", [e1, e2])

    proxy_d = AuditProxy(d)

    print(f"Department Name: {proxy_d.name}")
    print(f"Chief: {proxy_d.chief_name}")

    proxy_employees = proxy_d.employees
    proxy_e1 = proxy_employees[0]
    print(f"First Employee Name: {proxy_e1.name}")

    proxy_e1.position = "Senior Developer"
    print(f"Updated Position: {e1.position}")

    print("\nAudit History:")
    for entry in proxy_d.get_history():
        print(entry)

    name_attr = proxy_d.name
    print(f"Type of name_attr: {type(name_attr)}")

    d.chief_name = "New Chief"
    print(f"Chief after direct change: {proxy_d.chief_name}")

    _ = proxy_d.get_history()
    print("\nHistory after direct change and get_history call:")
    for entry in proxy_d.get_history():
        print(entry)