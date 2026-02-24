package com.collab.auth.repository;

import com.collab.auth.entity.Invite;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface InviteRepository extends JpaRepository<Invite, Long> {
    Optional<Invite> findByToken(String token);
    boolean existsByDocIdAndInviteeEmailAndStatus(Long docId, String email, Invite.InviteStatus status);
}
