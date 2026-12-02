package modules

import "fmt"

// Error is a refusal of the module system. Its text is a short Chinese sentence the app can show as is; Code is
// stable, and errors.Is matches two errors with the same code.
type Error struct {
	Code string
	Text string
}

func (e *Error) Error() string { return e.Text }

// Is reports whether target is an *Error with the same code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// with returns a copy of e whose text adds detail.
func (e *Error) with(detail string) *Error {
	return &Error{Code: e.Code, Text: e.Text + "：" + detail}
}

func (e *Error) withf(format string, args ...any) *Error { return e.with(fmt.Sprintf(format, args...)) }

// Refusals. The texts are what the app shows.
var (
	ErrNotInitialized = &Error{"notInitialized", "模块目录尚未初始化"}
	ErrUnknownModule  = &Error{"unknownModule", "未知模块"}
	ErrTooLarge       = &Error{"tooLarge", "文件超过大小限制"}
	ErrFormat         = &Error{"format", "文件格式无效"}
	ErrUnknownKey     = &Error{"unknownKey", "签名密钥不受信任"}
	ErrSignature      = &Error{"signature", "签名无效"}
	ErrExpired        = &Error{"expired", "更新索引已过期"}
	ErrRollback       = &Error{"rollback", "更新索引比已接受的版本旧"}
	ErrNoIndex        = &Error{"noIndex", "请先检查更新"}
	ErrNotInIndex     = &Error{"notInIndex", "更新索引中没有这个版本"}
	ErrIncompatible   = &Error{"incompatible", "这个版本需要更新应用"}
	ErrHash           = &Error{"hash", "文件与签名的校验和不符"}
	ErrBounds         = &Error{"bounds", "超出允许的范围"}
	ErrRequiredCase   = &Error{"requiredCase", "必需用例未通过"}
	ErrNotStaged      = &Error{"notStaged", "这个版本尚未下载"}
	ErrBuiltin        = &Error{"builtin", "这是内置版本"}
	ErrStorage        = &Error{"storage", "无法读写模块目录"}
)

// requiredCaseError is ErrRequiredCase with reason, a "必需用例「…」未通过" line, as its whole text.
func requiredCaseError(reason string) *Error { return &Error{Code: ErrRequiredCase.Code, Text: reason} }
