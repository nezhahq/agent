package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"

	"github.com/nezhahq/agent/model"
)

func fsTransferUpload(stream fsTransferStream, req *model.FsTransferRequest) {
	clean, err := resolveFsPath(req.Path)
	if err != nil {
		sendXferErr(stream, "invalid path: "+err.Error())
		return
	}
	if err := refuseFsTransferUploadAtRoot(clean); err != nil {
		sendXferErr(stream, fsErrMsg(err))
		return
	}
	if req.Size < 0 || req.Size > model.MCPFsTransferMaxSize {
		sendXferErr(stream, "size out of range: must be 0..100MiB")
		return
	}
	var digest string
	var headerErr error
	ctx := context.Background()
	if contextual, ok := stream.(interface{ Context() context.Context }); ok {
		ctx = contextual.Context()
	}
	err = writeMCPFile(ctx, clean, req.Mode, req.IfMatchSHA256, req.CreateDirs, func(writer io.Writer) error {
		headerErr = sendXferFixedHeader(stream, model.MCPFsXferMagicUploadHdr, uint64(req.Size), nil)
		if headerErr != nil {
			return headerErr
		}
		recv := func() ([]byte, error) {
			data, err := stream.Recv()
			if err != nil {
				return nil, err
			}
			return data.GetData(), nil
		}
		h := sha256.New()
		if _, err := receiveUploadBody(recv, writer, h, req.Size); err != nil {
			return err
		}
		digest = hex.EncodeToString(h.Sum(nil))
		if req.ExpectedSHA256 != "" && digest != req.ExpectedSHA256 {
			return errUploadDigestMismatch
		}
		return nil
	})
	if headerErr != nil {
		printf("FsTransfer 上传准备帧发送失败: %v", headerErr)
		return
	}
	if err != nil {
		sendXferErr(stream, writeTargetError(err))
		return
	}
	_ = sendXferOK(stream, digest, req.Size)
}

func enforceUploadOversend(payload []byte, remaining int64) ([]byte, error) {
	if int64(len(payload)) > remaining {
		return nil, errors.New("upload oversend: payload exceeds declared remaining size")
	}
	return payload, nil
}

func receiveUploadBody(recv func() ([]byte, error), writer io.Writer, digest hash.Hash, size int64) (int64, error) {
	var written int64
	remaining := size
	for remaining > 0 {
		payload, err := recv()
		if err != nil {
			return written, err
		}
		if len(payload) == 0 {
			continue
		}
		payload, err = enforceUploadOversend(payload, remaining)
		if err != nil {
			return written, err
		}
		n, err := writer.Write(payload)
		written += int64(n)
		if err != nil {
			return written, err
		}
		digest.Write(payload)
		remaining -= int64(len(payload))
	}
	return written, nil
}
