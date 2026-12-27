package sandbox

import "reflect"

// isNilValue 接口值的 nil 判定（含包装在接口里的 typed-nil 指针）——本包
// 登记/判定入口共用单源：只判 v == nil 会放行 typed-nil，随后在 nil 接收者上
// 解引用 panic（sandbox#305；判据与 llm.isNilValue / invoke.isNilStage 同形）。
func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface, reflect.Func:
		return rv.IsNil()
	}
	return false
}
