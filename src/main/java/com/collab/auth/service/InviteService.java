package com.collab.auth.service;

import com.collab.auth.entity.Invite;
import com.collab.auth.entity.User;
import com.collab.auth.repository.InviteRepository;
import com.collab.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class InviteService {

    private final InviteRepository inviteRepository;
    private final UserRepository userRepository;
    private final JavaMailSender mailSender;

    @Value("${app.frontend-url}")
    private String frontendUrl;

    @Value("${app.invite-expiry-hours}")
    private int expiryHours;

    @Transactional
    public void sendInvite(Long docId, String inviteeEmail, String role, Long inviterId) {
        User inviter = userRepository.findById(inviterId)
                .orElseThrow(() -> new RuntimeException("Inviter not found"));

        // Avoid duplicate pending invites
        if (inviteRepository.existsByDocIdAndInviteeEmailAndStatus(
                docId, inviteeEmail, Invite.InviteStatus.PENDING)) {
            throw new IllegalArgumentException("Pending invite already exists for this email");
        }

        String token = UUID.randomUUID().toString();
        Invite invite = Invite.builder()
                .docId(docId)
                .inviter(inviter)
                .inviteeEmail(inviteeEmail)
                .role(role)
                .token(token)
                .expiresAt(LocalDateTime.now().plusHours(expiryHours))
                .build();
        inviteRepository.save(invite);

        sendInviteEmail(inviteeEmail, inviter.getDisplayName(), token);
    }

    @Transactional
    public void acceptInvite(String token, Long acceptingUserId) {
        Invite invite = inviteRepository.findByToken(token)
                .orElseThrow(() -> new IllegalArgumentException("Invalid invite token"));

        if (invite.getStatus() != Invite.InviteStatus.PENDING) {
            throw new IllegalArgumentException("Invite is no longer valid");
        }
        if (invite.isExpired()) {
            invite.setStatus(Invite.InviteStatus.REVOKED);
            inviteRepository.save(invite);
            throw new IllegalArgumentException("Invite has expired");
        }

        invite.setStatus(Invite.InviteStatus.ACCEPTED);
        inviteRepository.save(invite);
        // Signal to Document Service (in full impl, call REST or publish Kafka event)
    }

    @Transactional
    public void revokeInvite(Long inviteId, Long requesterId) {
        Invite invite = inviteRepository.findById(inviteId)
                .orElseThrow(() -> new IllegalArgumentException("Invite not found"));

        // Only the inviter (doc owner) can revoke
        if (!invite.getInviter().getId().equals(requesterId)) {
            throw new SecurityException("Not authorized to revoke this invite");
        }
        invite.setStatus(Invite.InviteStatus.REVOKED);
        inviteRepository.save(invite);
    }

    @Async
    protected void sendInviteEmail(String to, String inviterName, String token) {
        String link = frontendUrl + "/invite/accept?token=" + token;
        SimpleMailMessage msg = new SimpleMailMessage();
        msg.setTo(to);
        msg.setSubject(inviterName + " invited you to collaborate on a document");
        msg.setText("Click the link below to join the document (expires in " + expiryHours + " hours):\n\n" + link);
        mailSender.send(msg);
    }
}
