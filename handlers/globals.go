package handlers

//گلوبال جمعی هست برای اینکه همه فایل ها بتونن ازش استفاده کنن
import (
	"database/sql"
	"sync"
	"time"
)

type OTPData struct {
	Code   string
	Expire time.Time
}

type API struct {
	DB     *sql.DB
	JWTKey []byte
}

var otpStore = struct {
	sync.RWMutex
	data map[string]OTPData
}{
	data: make(map[string]OTPData),
}
