package com.lalit.hymdall.dto;

import com.lalit.hymdall.entity.User;

public record RefreshTokenRotationResult(
        User user,
        String refreshToken
) {
}
