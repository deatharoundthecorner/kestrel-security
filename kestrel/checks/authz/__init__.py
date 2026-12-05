from . import idor, jwt, massassign, privesc, tokens, unauth

ALL = [unauth.UnauthenticatedAccess, idor.CrossIdentityIdor, idor.SequentialObjectAccess,
       privesc.VerticalEscalation, massassign.MassAssignment, jwt.JwtAudit,
       tokens.SessionTokenQuality]
