package com.lalit.hymdall.service;

import com.lalit.hymdall.dto.LoginRequest;
import com.lalit.hymdall.dto.LoginResult;
import com.lalit.hymdall.entity.User;

public interface AuthenticationService {
    LoginResult refresh(String rawRefreshToken);
    LoginResult authenticate(LoginRequest request);
    LoginResult issueTokensForUser(User user);
    void logout(String rawRefreshToken);
}
