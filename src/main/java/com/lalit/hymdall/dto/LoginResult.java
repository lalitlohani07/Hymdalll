package com.lalit.hymdall.dto;

import com.lalit.hymdall.dto.LoginResponse;

public record LoginResult(
        LoginResponse response,
        String refreshToken
) {
}