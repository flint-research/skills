use anchor_lang::prelude::*;

declare_id!("11111111111111111111111111111111");

#[program]
pub mod bridge {
    use super::*;

    pub fn set_authority(ctx: Context<SetAuthority>, next: Pubkey) -> Result<()> {
        ctx.accounts.bridge.authority = next;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SetAuthority<'info> {
    #[account(mut)]
    pub bridge: Account<'info, Bridge>,
    pub caller: Signer<'info>,
}

#[account]
pub struct Bridge {
    pub authority: Pubkey,
}
