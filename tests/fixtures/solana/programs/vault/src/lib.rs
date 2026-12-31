use anchor_lang::prelude::*;

declare_id!("11111111111111111111111111111111");

#[program]
pub mod vault {
    use super::*;

    pub fn set_authority(ctx: Context<SetAuthority>, next: Pubkey) -> Result<()> {
        ctx.accounts.vault.authority = next;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SetAuthority<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub caller: Signer<'info>,
}

#[account]
pub struct Vault {
    pub authority: Pubkey,
}
