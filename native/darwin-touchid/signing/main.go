//go:build darwin && cgo

package main

/*
#include <stddef.h>

typedef struct {
    char *value;
    char *error_message;
} SigningResult;
*/
import "C"

import (
	"errors"
	"unsafe"

	"github.com/yuxiandu/sudo-helper/internal/client/signer"
	"github.com/yuxiandu/sudo-helper/pkg/crypto"
)

const (
	maxRequestBytes        = 5 << 20
	maxWrappingSecretBytes = 4096
)

func nativeResult(value string, err error) C.SigningResult {
	if err != nil {
		return C.SigningResult{error_message: C.CString(err.Error())}
	}
	return C.SigningResult{value: C.CString(value)}
}

//export PrepareApproval
func PrepareApproval(input *C.char, inputSize C.size_t) C.SigningResult {
	if input == nil || inputSize == 0 || inputSize > maxRequestBytes {
		return nativeResult("", errors.New("invalid signing request size"))
	}
	review, err := signer.DarwinApprovalDisplay(C.GoBytes(unsafe.Pointer(input), C.int(inputSize)))
	return nativeResult(string(review), err)
}

//export SignApproval
func SignApproval(input *C.char, inputSize C.size_t, secret *C.char, secretSize C.size_t) C.SigningResult {
	if input == nil || inputSize == 0 || inputSize > maxRequestBytes {
		return nativeResult("", errors.New("invalid signing request size"))
	}
	if secret == nil || secretSize == 0 || secretSize > maxWrappingSecretBytes {
		return nativeResult("", errors.New("invalid wrapping secret size"))
	}

	wrappingSecret := C.GoBytes(unsafe.Pointer(secret), C.int(secretSize))
	defer crypto.ZeroBytes(wrappingSecret)
	signature, err := signer.SignDarwinApproval(C.GoBytes(unsafe.Pointer(input), C.int(inputSize)), wrappingSecret)
	return nativeResult(signature, err)
}

func main() {}
