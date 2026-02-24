package com.collab.auth.controller;

import com.collab.auth.service.InviteService;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/invite")
@RequiredArgsConstructor
public class InviteController {

    private final InviteService inviteService;

    @Data
    static class SendInviteRequest {
        @NotNull private Long docId;
        @Email @NotBlank private String email;
        @NotBlank private String role;  // VIEWER | EDITOR
    }

    @PostMapping("/send")
    public ResponseEntity<Void> sendInvite(
            @RequestBody SendInviteRequest req,
            Authentication auth) {
        Long inviterId = (Long) auth.getPrincipal();
        inviteService.sendInvite(req.getDocId(), req.getEmail(), req.getRole(), inviterId);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/accept")
    public ResponseEntity<Void> acceptInvite(
            @RequestParam String token,
            Authentication auth) {
        Long userId = (Long) auth.getPrincipal();
        inviteService.acceptInvite(token, userId);
        return ResponseEntity.ok().build();
    }

    @DeleteMapping("/{inviteId}")
    public ResponseEntity<Void> revokeInvite(
            @PathVariable Long inviteId,
            Authentication auth) {
        Long requesterId = (Long) auth.getPrincipal();
        inviteService.revokeInvite(inviteId, requesterId);
        return ResponseEntity.noContent().build();
    }
}
